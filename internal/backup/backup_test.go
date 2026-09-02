package backup_test

import (
	"context"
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
	return exec.CommandResult{ExitCode: 0}, nil
}

type fakeDiscoverer struct {
	factsList []domain.Facts
	idx       int
}

func (f *fakeDiscoverer) Discover(ctx context.Context) (domain.Facts, error) {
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

func TestManager_PostgresDown_BlocksBackup(t *testing.T) {
	disc := &fakeDiscoverer{
		factsList: []domain.Facts{
			{
				Postgres: domain.PostgresFacts{Running: false},
			},
		},
	}

	mgr := &backup.Manager{
		Runner:      &fakeRunner{},
		Discoverer:  disc,
		ToolVersion: "0.1.0",
	}

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when postgres is down")
	}

	if report.Status != "failed" {
		t.Errorf("expected report status failed, got: %s", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeDiscoveryFailed {
		t.Errorf("expected ErrCodeDiscoveryFailed, got: %+v", report.Error)
	}
}

func TestManager_StanzaMismatch_BlocksBackup(t *testing.T) {
	disc := &fakeDiscoverer{
		factsList: []domain.Facts{
			{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					SystemIdentifier: "12345",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:   true,
					Configured:  false,
					MatchStatus: domain.StanzaMatchMismatch,
				},
			},
		},
	}

	mgr := &backup.Manager{
		Runner:      &fakeRunner{},
		Discoverer:  disc,
		ToolVersion: "0.1.0",
	}

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err == nil {
		t.Fatalf("expected error when stanza is mismatched")
	}

	if report.Error == nil || report.Error.Code != "pgbackrest_not_configured" {
		t.Errorf("expected pgbackrest_not_configured error, got: %+v", report.Error)
	}
}

func TestManager_SuccessfulBackup(t *testing.T) {
	var executedArgs []string
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			executedArgs = args
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	preFacts := domain.Facts{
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

	postFacts := preFacts
	postFacts.PgBackRest.Backups = []domain.BackupFacts{
		{
			Label:     "20260902-224500F",
			Type:      "full",
			StartedAt: time.Now().Add(-1 * time.Minute),
			StoppedAt: time.Now(),
			LSNStart:  "0/1500028",
			LSNStop:   "0/1500100",
			SizeBytes: 33554432,
		},
	}

	disc := &fakeDiscoverer{
		factsList: []domain.Facts{preFacts, postFacts},
	}

	mgr := &backup.Manager{
		Runner:      runner,
		Discoverer:  disc,
		ToolVersion: "0.1.0",
	}

	report, err := mgr.CreateBackup(context.Background(), backup.BackupOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if report.Status != "success" {
		t.Errorf("expected report status success, got: %s", report.Status)
	}
	if report.Label != "20260902-224500F" {
		t.Errorf("expected label 20260902-224500F, got: %s", report.Label)
	}
	if report.LSNStart != "0/1500028" || report.LSNStop != "0/1500100" {
		t.Errorf("expected LSN range 0/1500028 -> 0/1500100, got: %s -> %s", report.LSNStart, report.LSNStop)
	}
	if report.SizeBytes != 33554432 {
		t.Errorf("expected size 33554432, got: %d", report.SizeBytes)
	}

	// Verify command execution
	var foundBackup bool
	for _, arg := range executedArgs {
		if arg == "backup" {
			foundBackup = true
		}
	}
	if !foundBackup {
		t.Errorf("expected 'backup' in executed command arguments, got: %v", executedArgs)
	}
}
