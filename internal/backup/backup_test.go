package backup_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/backup"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
)

type fakeRunner struct {
	runFn func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	return "/usr/bin/" + file, nil
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	if f.runFn != nil {
		return f.runFn(ctx, name, args...)
	}
	for _, a := range args {
		if a == "info" {
			return exec.CommandResult{
				ExitCode: 0,
				Stdout: []byte(`[{
					"name": "main",
					"status": {"code": 0, "message": "ok"},
					"db": [{"id": 1, "system-id": 12345}],
					"backup": [
						{"label": "20260902-120000I", "database": {"id": 1}, "tablespace": []},
						{"label": "20260902-120000F", "database": {"id": 1}, "tablespace": []}
					]
				}]`),
			}, nil
		}
	}
	return exec.CommandResult{ExitCode: 0}, nil
}

type fakeDiscoverer struct {
	discoverFn func(ctx context.Context) (domain.Facts, error)
	factsList  []domain.Facts
	idx        int
}

func (f *fakeDiscoverer) Discover(ctx context.Context) (domain.Facts, error) {
	if f.discoverFn != nil {
		return f.discoverFn(ctx)
	}
	if len(f.factsList) == 0 {
		return domain.Facts{}, nil
	}
	if f.idx >= len(f.factsList) {
		return f.factsList[len(f.factsList)-1], nil
	}
	res := f.factsList[f.idx]
	f.idx++
	return res, nil
}

func (f *fakeDiscoverer) DiscoverPlanningState(ctx context.Context, managedConfPath string, repoCfg domain.RepositoryConfig) (domain.PlanningState, error) {
	facts, err := f.Discover(ctx)
	return domain.PlanningState{Recovery: facts}, err
}

func validPreFacts() domain.Facts {
	return domain.Facts{
		Postgres: domain.PostgresFacts{
			Running:          true,
			Inspectable:      true,
			MajorVersion:     16,
			ClusterName:      "main",
			SystemIdentifier: "12345",
		},
		WAL: domain.WALFacts{
			Level:          "replica",
			ArchiveMode:    "on",
			ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
		},
		PgBackRest: domain.PgBackRestFacts{
			Installed:        true,
			Configured:       true,
			Stanza:           "main",
			SystemIdentifier: "12345",
			MatchStatus:      domain.StanzaMatchMatched,
			Backups:          []domain.BackupFacts{},
		},
	}
}

// 1. pgbackrest backup exit 0 + post-discovery error => failed
func TestManager_PostDiscoveryError_FailsBackup(t *testing.T) {
	pre := validPreFacts()
	callCount := 0
	disc := &fakeDiscoverer{
		discoverFn: func(ctx context.Context) (domain.Facts, error) {
			callCount++
			if callCount == 1 {
				return pre, nil
			}
			return domain.Facts{}, errors.New("post discovery connection failed")
		},
	}

	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when post-discovery fails")
	}
	if report.Status != "failed" {
		t.Errorf("expected report status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupPostDiscovery {
		t.Errorf("expected ErrCodeBackupPostDiscovery, got %+v", report.Error)
	}
}

// 2. exit 0 + no new backup => failed
func TestManager_NoNewBackup_FailsBackup(t *testing.T) {
	pre := validPreFacts()
	post := pre // No new backup in post!

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when no new backup appeared")
	}
	if report.Status != "failed" {
		t.Errorf("expected report status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupNotCreated {
		t.Errorf("expected ErrCodeBackupNotCreated, got %+v", report.Error)
	}
}

// 3. pre-existing latest backup is NOT accepted as newly-created backup
func TestManager_PreExistingBackupNotAcceptedAsNew(t *testing.T) {
	oldBackup := domain.BackupFacts{
		Label:     "20260901-100000F",
		Type:      "full",
		StartedAt: time.Now().Add(-24 * time.Hour),
		StoppedAt: time.Now().Add(-23 * time.Hour),
	}
	pre := validPreFacts()
	pre.PgBackRest.Backups = []domain.BackupFacts{oldBackup}

	post := pre // Post still only contains oldBackup!
	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}

	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when backup command created no new backup")
	}
	if report.Status != "failed" {
		t.Errorf("expected report status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupNotCreated {
		t.Errorf("expected ErrCodeBackupNotCreated, got %+v", report.Error)
	}
}

// 4. exact one new backup => success + exact label
func TestManager_ExactNewBackup_Success(t *testing.T) {
	oldBackup := domain.BackupFacts{
		Label:     "20260901-100000F",
		Type:      "full",
		StartedAt: time.Now().Add(-24 * time.Hour),
		StoppedAt: time.Now().Add(-23 * time.Hour),
	}
	newBackup := domain.BackupFacts{
		Label:     "20260902-120000I",
		Type:      "incr",
		StartedAt: time.Now().Add(-1 * time.Minute),
		StoppedAt: time.Now(),
		LSNStart:  "0/1600000",
		LSNStop:   "0/1600100",
		SizeBytes: 1048576,
	}

	pre := validPreFacts()
	pre.PgBackRest.Backups = []domain.BackupFacts{oldBackup}

	post := pre
	post.PgBackRest.Backups = []domain.BackupFacts{oldBackup, newBackup}

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Status != "success" {
		t.Errorf("expected report status success, got %q", report.Status)
	}
	if report.Label != "20260902-120000I" {
		t.Errorf("expected created label 20260902-120000I, got %q", report.Label)
	}
	if report.LSNStart != "0/1600000" || report.LSNStop != "0/1600100" {
		t.Errorf("expected LSN range 0/1600000 -> 0/1600100, got %s -> %s", report.LSNStart, report.LSNStop)
	}
}

// 5. wrong explicit stanza => refusal before backup command
func TestManager_WrongExplicitStanza_RefusedBeforeCommand(t *testing.T) {
	commandRan := false
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			commandRan = true
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	pre := validPreFacts()
	disc := &fakeDiscoverer{factsList: []domain.Facts{pre}}

	mgr := backup.NewManager(runner, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{Stanza: "foreign_stanza"})
	if err == nil {
		t.Fatalf("expected error on mismatched explicit stanza")
	}
	if commandRan {
		t.Errorf("expected zero command execution on stanza mismatch")
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeStanzaMismatch {
		t.Errorf("expected ErrCodeStanzaMismatch, got %+v", report.Error)
	}
}

// 6. missing discovered stanza => refusal
func TestManager_MissingDiscoveredStanza_Refused(t *testing.T) {
	pre := validPreFacts()
	pre.PgBackRest.Stanza = "" // missing!

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre}}
	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when stanza is missing")
	}
	if report.Error == nil || report.Error.Code != "pgbackrest_not_configured" {
		t.Errorf("expected pgbackrest_not_configured, got %+v", report.Error)
	}
}

// 7. invalid backup type => refusal before mutation
func TestManager_InvalidBackupType_RefusedBeforeCommand(t *testing.T) {
	commandRan := false
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			commandRan = true
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	pre := validPreFacts()
	disc := &fakeDiscoverer{factsList: []domain.Facts{pre}}

	mgr := backup.NewManager(runner, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{Type: "malicious_type; rm -rf /"})
	if err == nil {
		t.Fatalf("expected error on invalid backup type")
	}
	if commandRan {
		t.Errorf("command ran despite invalid backup type")
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupTypeInvalid {
		t.Errorf("expected ErrCodeBackupTypeInvalid, got %+v", report.Error)
	}
}

// 8. changed/foreign identity after operation => failure
func TestManager_ChangedIdentityAfterOperation_Fails(t *testing.T) {
	pre := validPreFacts()
	post := pre
	post.Postgres.SystemIdentifier = "999999999" // Identity changed during backup!
	post.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260902-120000F",
			Type:      "full",
			StartedAt: time.Now().Add(-1 * time.Minute),
			StoppedAt: time.Now(),
		},
	}

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when cluster identity changed after backup")
	}
	if report.Status != "failed" {
		t.Errorf("expected report status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupIdentityMismatch {
		t.Errorf("expected ErrCodeBackupIdentityMismatch, got %+v", report.Error)
	}
}

// P0-6: ambiguous backup creation (>1 new backups) => fails closed
func TestManager_AmbiguousNewBackups_Fails(t *testing.T) {
	pre := validPreFacts()
	post := pre
	post.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260902-120000F",
			Type:      "full",
			StartedAt: time.Now().Add(-1 * time.Minute),
			StoppedAt: time.Now(),
		},
		{
			Label:     "20260902-120100I",
			Type:      "incr",
			StartedAt: time.Now().Add(-30 * time.Second),
			StoppedAt: time.Now(),
		},
	}

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when multiple new backups appeared")
	}
	if report.Status != "failed" {
		t.Errorf("expected report status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupAmbiguousCreation {
		t.Errorf("expected ErrCodeBackupAmbiguousCreation, got %+v", report.Error)
	}
}

// P0-6: candidate backup wrong type => fails
func TestManager_NewBackupWrongType_Fails(t *testing.T) {
	pre := validPreFacts()
	post := pre
	post.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260902-120000I",
			Type:      "diff", // requested full, got diff
			StartedAt: time.Now().Add(-1 * time.Minute),
			StoppedAt: time.Now(),
		},
	}

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{Type: "full"})
	if err == nil {
		t.Fatalf("expected error when created backup type doesn't match")
	}
	if report.Status != "failed" {
		t.Errorf("expected report status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupPostDiscovery {
		t.Errorf("expected ErrCodeBackupPostDiscovery, got %+v", report.Error)
	}
}

// P0-6: post pgbackrest MatchStatus != matched => fails
func TestManager_PostPgBackRestMatchStatusMismatch_Fails(t *testing.T) {
	pre := validPreFacts()
	post := pre
	post.PgBackRest.MatchStatus = domain.StanzaMatchMismatch
	post.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260902-120000F",
			Type:      "full",
			StartedAt: time.Now().Add(-1 * time.Minute),
			StoppedAt: time.Now(),
		},
	}

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(&fakeRunner{}, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when post MatchStatus is mismatched")
	}
	if report.Status != "failed" {
		t.Errorf("expected report status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupIdentityMismatch {
		t.Errorf("expected ErrCodeBackupIdentityMismatch, got %+v", report.Error)
	}
}

func TestManager_ExplicitIncr_NoPriorBackup_RefusedBeforeCommand(t *testing.T) {
	commandRan := false
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			commandRan = true
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	pre := validPreFacts()
	pre.PgBackRest.Backups = []domain.BackupFacts{} // Empty!
	disc := &fakeDiscoverer{factsList: []domain.Facts{pre}}

	mgr := backup.NewManager(runner, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{Type: "incr"})
	if err == nil {
		t.Fatalf("expected error when explicit incr requested with empty repo")
	}
	if commandRan {
		t.Errorf("expected ZERO backup commands when base backup required")
	}
	if report.Status != "failed" {
		t.Errorf("expected status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupBaseRequired {
		t.Errorf("expected ErrCodeBackupBaseRequired, got %+v", report.Error)
	}
}

func TestManager_ExplicitDiff_NoPriorBackup_RefusedBeforeCommand(t *testing.T) {
	commandRan := false
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			commandRan = true
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	pre := validPreFacts()
	pre.PgBackRest.Backups = []domain.BackupFacts{} // Empty!
	disc := &fakeDiscoverer{factsList: []domain.Facts{pre}}

	mgr := backup.NewManager(runner, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{Type: "diff"})
	if err == nil {
		t.Fatalf("expected error when explicit diff requested with empty repo")
	}
	if commandRan {
		t.Errorf("expected ZERO backup commands when base backup required")
	}
	if report.Status != "failed" {
		t.Errorf("expected status failed, got %q", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeBackupBaseRequired {
		t.Errorf("expected ErrCodeBackupBaseRequired, got %+v", report.Error)
	}
}

func TestManager_ExplicitFull_ExecutesFull(t *testing.T) {
	var backupTypeFlag string
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			for _, a := range args {
				if a == "info" {
					return exec.CommandResult{
						ExitCode: 0,
						Stdout: []byte(`[{
							"name": "main",
							"status": {"code": 0, "message": "ok"},
							"db": [{"id": 1, "system-id": 12345}],
							"backup": [
								{"label": "20260902-120000F", "database": {"id": 1}, "tablespace": []}
							]
						}]`),
					}, nil
				}
				if strings.HasPrefix(a, "--type=") {
					backupTypeFlag = a
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	pre := validPreFacts()
	post := pre
	post.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260902-120000F",
			Type:      "full",
			StartedAt: time.Now().Add(-1 * time.Minute),
			StoppedAt: time.Now(),
		},
	}

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(runner, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{Type: "full"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Status != "success" {
		t.Errorf("expected status success, got %q", report.Status)
	}
	if backupTypeFlag != "--type=full" {
		t.Errorf("expected --type=full flag, got %q", backupTypeFlag)
	}
}

func TestManager_OmittedType_EmptyRepo_DefaultsToFull(t *testing.T) {
	var backupTypeFlag string
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			for _, a := range args {
				if a == "info" {
					return exec.CommandResult{
						ExitCode: 0,
						Stdout: []byte(`[{
							"name": "main",
							"status": {"code": 0, "message": "ok"},
							"db": [{"id": 1, "system-id": 12345}],
							"backup": [
								{"label": "20260902-120000F", "database": {"id": 1}, "tablespace": []}
							]
						}]`),
					}, nil
				}
				if strings.HasPrefix(a, "--type=") {
					backupTypeFlag = a
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	pre := validPreFacts()
	pre.PgBackRest.Backups = []domain.BackupFacts{} // Empty
	post := pre
	post.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260902-120000F",
			Type:      "full",
			StartedAt: time.Now().Add(-1 * time.Minute),
			StoppedAt: time.Now(),
		},
	}

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(runner, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.BackupType != "full" {
		t.Errorf("expected BackupType=full when omitted on empty repo, got %q", report.BackupType)
	}
	if backupTypeFlag != "--type=full" {
		t.Errorf("expected --type=full, got %q", backupTypeFlag)
	}
}

func TestManager_OmittedType_ExistingRepo_DefaultsToIncr(t *testing.T) {
	var backupTypeFlag string
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			for _, a := range args {
				if a == "info" {
					return exec.CommandResult{
						ExitCode: 0,
						Stdout: []byte(`[{
							"name": "main",
							"status": {"code": 0, "message": "ok"},
							"db": [{"id": 1, "system-id": 12345}],
							"backup": [
								{"label": "20260902-120000I", "database": {"id": 1}, "tablespace": []}
							]
						}]`),
					}, nil
				}
				if strings.HasPrefix(a, "--type=") {
					backupTypeFlag = a
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	pre := validPreFacts()
	pre.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260901-100000F",
			Type:      "full",
			StartedAt: time.Now().Add(-24 * time.Hour),
			StoppedAt: time.Now().Add(-23 * time.Hour),
		},
	}
	post := pre
	post.PgBackRest.Backups = append(post.PgBackRest.Backups, domain.BackupFacts{
		Label:     "20260902-120000I",
		Type:      "incr",
		StartedAt: time.Now().Add(-1 * time.Minute),
		StoppedAt: time.Now(),
	})

	disc := &fakeDiscoverer{factsList: []domain.Facts{pre, post}}
	mgr := backup.NewManager(runner, "0.1.0")
	mgr.Discoverer = disc

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.BackupType != "incr" {
		t.Errorf("expected BackupType=incr when omitted on existing repo, got %q", report.BackupType)
	}
	if backupTypeFlag != "--type=incr" {
		t.Errorf("expected --type=incr, got %q", backupTypeFlag)
	}
}
