package executor_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/executor"
	"github.com/minibikini/pgsafe/internal/planner"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type casMockConn struct {
	entries []postgres.FileSettingEntry
}

type casMockRow struct {
	entry postgres.FileSettingEntry
	found bool
}

func (r *casMockRow) Scan(dest ...any) error {
	if !r.found {
		return fmt.Errorf("no rows")
	}
	*dest[0].(*string) = r.entry.Name
	*dest[1].(*string) = r.entry.Setting
	*dest[2].(*string) = "configuration file"
	*dest[3].(*string) = r.entry.SourceFile
	*dest[4].(*int) = 1
	return nil
}

func (m *casMockConn) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	for _, e := range m.entries {
		if strings.Contains(sql, fmt.Sprintf("name = '%s'", e.Name)) {
			return &casMockRow{entry: e, found: true}
		}
	}
	return &casMockRow{found: false}
}

func (m *casMockConn) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return &casMockRows{entries: m.entries}, nil
}

func (m *casMockConn) Close(ctx context.Context) error {
	return nil
}

type casMockRows struct {
	entries []postgres.FileSettingEntry
	idx     int
}

func (r *casMockRows) Close() {}
func (r *casMockRows) Err() error { return nil }
func (r *casMockRows) CommandTag() pgconn.CommandTag { return pgconn.CommandTag{} }
func (r *casMockRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *casMockRows) Next() bool {
	return r.idx < len(r.entries)
}
func (r *casMockRows) Scan(dest ...any) error {
	if r.idx >= len(r.entries) {
		return fmt.Errorf("out of range")
	}
	e := r.entries[r.idx]
	r.idx++
	*dest[0].(*string) = e.Name
	*dest[1].(*string) = e.Setting
	*dest[2].(*string) = e.SourceFile
	*dest[3].(*string) = e.Error
	*dest[4].(*int) = e.SeqNo
	*dest[5].(*bool) = e.Applied
	return nil
}
func (r *casMockRows) Values() ([]any, error) { return nil, nil }
func (r *casMockRows) RawValues() [][]byte { return nil }
func (r *casMockRows) Conn() *pgx.Conn { return nil }


type recordingRunner struct {
	commands [][]string
	runFn    func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (r *recordingRunner) LookPath(file string) (string, error) {
	return "/bin/" + file, nil
}

func (r *recordingRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	full := append([]string{name}, args...)
	r.commands = append(r.commands, full)
	if r.runFn != nil {
		return r.runFn(ctx, name, args...)
	}
	return exec.CommandResult{ExitCode: 0}, nil
}

// 1. File written -> kill -> rerun -> ALREADY + continue
func TestExecutor_CAS_FileWrite_KillAndRerun(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgsafe.conf")
	orig := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = confPath
	defer func() { domain.ManagedConfFilePath = orig }()

	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_conf",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   domain.ActionAdd,
			File: &domain.FileOperation{
				Path:        confPath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before:      domain.FileState{Exists: false},
			},
		},
	}

	runner := &recordingRunner{}
	engine := &executor.Executor{Runner: runner}

	// First run writes the file
	report1, err1 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err1 != nil {
		t.Fatalf("first run failed: %v", err1)
	}
	if report1.Operations[0].Status != executor.OpStatusApplied {
		t.Errorf("expected OpStatusApplied on run 1, got: %s", report1.Operations[0].Status)
	}

	// Second run (simulating restart/rerun after crash)
	report2, err2 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err2 != nil {
		t.Fatalf("second run failed: %v", err2)
	}
	if report2.Operations[0].Status != executor.OpStatusAlreadySatisfied {
		t.Errorf("expected OpStatusAlreadySatisfied on run 2, got: %s", report2.Operations[0].Status)
	}
}

// 2. Secret written -> kill -> rerun -> ALREADY + continue
func TestExecutor_CAS_SecretMaterialize_KillAndRerun(t *testing.T) {
	tempDir := t.TempDir()
	secPath := filepath.Join(tempDir, "pgsafe-secrets.conf")
	orig := domain.ManagedSecretsFilePath
	domain.ManagedSecretsFilePath = secPath
	defer func() { domain.ManagedSecretsFilePath = orig }()

	keyVal := "AKIAIOSFODNN7EXAMPLE"
	secVal := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	keyFP := executor.HashString(keyVal)
	secFP := executor.HashString(secVal)

	envMap := map[string]string{
		"AWS_ACCESS_KEY_ID":     keyVal,
		"AWS_SECRET_ACCESS_KEY": secVal,
	}
	envGetter := func(k string) string { return envMap[k] }

	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        secPath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before:      domain.FileState{Exists: false},
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: keyFP},
					{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: secFP},
				},
			},
		},
	}

	runner := &recordingRunner{}
	engine := &executor.Executor{
		Runner:    runner,
		EnvGetter: envGetter,
	}

	// First run
	report1, err1 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err1 != nil {
		t.Fatalf("first run failed: %v", err1)
	}
	if report1.Operations[0].Status != executor.OpStatusApplied {
		t.Errorf("expected OpStatusApplied on run 1, got: %s", report1.Operations[0].Status)
	}

	// Second run -> ALREADY_SATISFIED
	report2, err2 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err2 != nil {
		t.Fatalf("second run failed: %v", err2)
	}
	if report2.Operations[0].Status != executor.OpStatusAlreadySatisfied {
		t.Errorf("expected OpStatusAlreadySatisfied on run 2, got: %s", report2.Operations[0].Status)
	}
}

// 3. Systemd units written -> kill -> rerun -> units ALREADY, daemon-reload again, enable/start proceeds
func TestExecutor_CAS_Systemd_KillAndRerun(t *testing.T) {
	doc := validDoc("main")

	var unitsWritten bool
	var daemonReloaded bool
	var enabledStarted bool

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 0 {
				switch args[0] {
				case "daemon-reload":
					daemonReloaded = true
					return exec.CommandResult{ExitCode: 0}, nil
				case "is-enabled":
					if enabledStarted {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
					}
					return exec.CommandResult{ExitCode: 1, Stdout: []byte("disabled\n")}, nil
				case "is-active":
					if enabledStarted {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
					}
					return exec.CommandResult{ExitCode: 1, Stdout: []byte("inactive\n")}, nil
				case "enable":
					enabledStarted = true
					return exec.CommandResult{ExitCode: 0}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()
	unitPath := filepath.Join(tempDir, "pgsafe-backup-full.timer")

	doc.Operations = []domain.Operation{
		{
			ID:       "create_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.timer",
				UnitType: "timer",
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "reload_daemon",
			Kind:     domain.OpSystemdDaemonReload,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
		},
		{
			ID:       "enable_timer",
			Kind:     domain.OpSystemdUnitEnableStart,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.timer",
				UnitType: "timer",
			},
		},
	}

	// Point unit target path to tempDir for test
	canonicalContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	_ = os.WriteFile(unitPath, []byte(canonicalContent), 0644)
	unitsWritten = true
	_ = unitsWritten

	engine := &executor.Executor{Runner: runner}

	// First execution with units already written to disk
	report1, err1 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err1 != nil {
		t.Fatalf("first execution failed: %v", err1)
	}

	// Unit write was already satisfied
	if report1.Operations[0].Status != executor.OpStatusAlreadySatisfied {
		t.Errorf("expected unit write to be OpStatusAlreadySatisfied, got: %s", report1.Operations[0].Status)
	}
	// Daemon reload executed as barrier
	if report1.Operations[1].Status != executor.OpStatusApplied {
		t.Errorf("expected daemon reload OpStatusApplied, got: %s", report1.Operations[1].Status)
	}
	if !daemonReloaded {
		t.Errorf("expected daemon-reload to be executed")
	}
	// Enable/start executed
	if report1.Operations[2].Status != executor.OpStatusApplied {
		t.Errorf("expected enable/start OpStatusApplied, got: %s", report1.Operations[2].Status)
	}

	// Rerun after both unit written and timer active
	daemonReloaded = false
	report2, err2 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err2 != nil {
		t.Fatalf("second execution failed: %v", err2)
	}
	// Unit write is already satisfied
	if report2.Operations[0].Status != executor.OpStatusAlreadySatisfied {
		t.Errorf("expected unit write to be OpStatusAlreadySatisfied, got: %s", report2.Operations[0].Status)
	}
	// Daemon reload barrier executed again
	if report2.Operations[1].Status != executor.OpStatusApplied {
		t.Errorf("expected daemon reload OpStatusApplied, got: %s", report2.Operations[1].Status)
	}
	// Enable/start is now ALREADY_SATISFIED
	if report2.Operations[2].Status != executor.OpStatusAlreadySatisfied {
		t.Errorf("expected enable/start to be OpStatusAlreadySatisfied on rerun, got: %s", report2.Operations[2].Status)
	}
}

// 4. Stanza created -> kill -> rerun -> stanza ALREADY
func TestExecutor_CAS_Stanza_KillAndRerun(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: "1234567890",
			},
		},
	}

	var stanzaExists bool
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			for _, a := range args {
				if a == "info" {
					if stanzaExists {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"db":[{"system-id":1234567890}]}]`)}, nil
					}
					return exec.CommandResult{ExitCode: 1, Stderr: []byte("stanza not found")}, nil
				}
				if a == "stanza-create" {
					stanzaExists = true
					return exec.CommandResult{ExitCode: 0}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := &executor.Executor{Runner: runner}

	// Run 1: creates stanza
	rep1, err1 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err1 != nil {
		t.Fatalf("run 1 failed: %v", err1)
	}
	if rep1.Operations[0].Status != executor.OpStatusApplied {
		t.Errorf("expected OpStatusApplied, got: %s", rep1.Operations[0].Status)
	}

	// Run 2: stanza already created
	rep2, err2 := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err2 != nil {
		t.Fatalf("run 2 failed: %v", err2)
	}
	if rep2.Operations[0].Status != executor.OpStatusAlreadySatisfied {
		t.Errorf("expected OpStatusAlreadySatisfied on rerun, got: %s", rep2.Operations[0].Status)
	}
}

// 5. Postgres restarted -> kill -> rerun -> restart ALREADY
func TestExecutor_CAS_PostgresRestart_KillAndRerun(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:              "restart_pg",
			Kind:            domain.OpServiceRestart,
			Category:        domain.CategoryService,
			Action:          domain.ActionModify,
			RequiresRestart: true,
			Service: &domain.ServiceOperation{
				ServiceName: "postgresql@16-main.service",
				ClusterName: "16/main",
				Action:      "restart",
			},
		},
	}

	var restarted bool
	mockC := &casMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: doc.PostgresPostcondition.ConfigPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: doc.PostgresPostcondition.ConfigPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: doc.PostgresPostcondition.ConfigPath, SeqNo: 3, Applied: true},
		},
	}

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
				restarted = true
				return exec.CommandResult{ExitCode: 0}, nil
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := &executor.Executor{
		Runner: runner,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}

	// Effective settings already match postcondition -> evaluates to ALREADY_SATISFIED!
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Operations[0].Status != executor.OpStatusAlreadySatisfied {
		t.Errorf("expected OpStatusAlreadySatisfied when effective settings match, got: %s", rep.Operations[0].Status)
	}
	if restarted {
		t.Errorf("expected no restart when settings already converged")
	}
}

// 6. External file changed after plan -> CONFLICT before touching it
func TestExecutor_CAS_ExternalFileChanged_Conflict(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgsafe.conf")
	orig := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = confPath
	defer func() { domain.ManagedConfFilePath = orig }()

	// Plan was made when file had hash H1
	plannedHash := executor.HashString("planned content")
	_ = os.WriteFile(confPath, []byte("externally modified content"), 0640)

	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_conf",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        confPath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      plannedHash,
					Permissions: "0640",
				},
			},
		},
	}

	engine := &executor.Executor{Runner: &recordingRunner{}}

	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error on external file modification")
	}
	if report.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected status blocked, got: %s", report.Status)
	}
	if report.Error.Code != "stale_plan_precondition_failed" {
		t.Errorf("expected stale_plan_precondition_failed, got: %s", report.Error.Code)
	}
}

// 7. Secret env rotated -> CONFLICT before secret mutation
func TestExecutor_CAS_SecretRotated_Conflict(t *testing.T) {
	tempDir := t.TempDir()
	secPath := filepath.Join(tempDir, "pgsafe-secrets.conf")
	orig := domain.ManagedSecretsFilePath
	domain.ManagedSecretsFilePath = secPath
	defer func() { domain.ManagedSecretsFilePath = orig }()

	oldKeyFP := strings.Repeat("1", 64)
	secFP := strings.Repeat("2", 64)

	// Environment currently has a rotated key!
	envGetter := func(k string) string {
		if k == "AWS_ACCESS_KEY_ID" {
			return "new-rotated-key"
		}
		if k == "AWS_SECRET_ACCESS_KEY" {
			return "sec-value"
		}
		return ""
	}

	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        secPath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before:      domain.FileState{Exists: false},
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: oldKeyFP},
					{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: secFP},
				},
			},
		},
	}

	engine := &executor.Executor{
		Runner:    &recordingRunner{},
		EnvGetter: envGetter,
	}

	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error on rotated secret env")
	}
	if report.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected status blocked on secret rotation, got: %s", report.Status)
	}
	if report.Error.Code != "stale_plan_precondition_failed" {
		t.Errorf("expected stale_plan_precondition_failed, got: %s", report.Error.Code)
	}
}

// 8. Desired bytes but wrong mode -> PENDING metadata repair
func TestExecutor_CAS_DesiredBytesWrongPermissions_RepairsMetadata(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgsafe.conf")
	orig := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = confPath
	defer func() { domain.ManagedConfFilePath = orig }()

	doc := validDoc("main")
	desiredContent := planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)

	// Write file with wrong permissions (0600 instead of 0640)
	if err := os.WriteFile(confPath, []byte(desiredContent), 0600); err != nil {
		t.Fatalf("failed setup: %v", err)
	}

	doc.Operations = []domain.Operation{
		{
			ID:       "write_conf",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        confPath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(desiredContent),
					Permissions: "0600",
				},
			},
		},
	}

	engine := &executor.Executor{Runner: &recordingRunner{}}

	// Should not conflict! Evaluates to PENDING (metadata repair) and applies
	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("expected metadata repair to succeed, got error: %v", err)
	}
	if report.Operations[0].Status != executor.OpStatusApplied {
		t.Errorf("expected OpStatusApplied for metadata repair, got: %s", report.Operations[0].Status)
	}

	// Verify permissions repaired
	st, _ := os.Stat(confPath)
	actualPerm := fmt.Sprintf("%04o", st.Mode().Perm())
	if actualPerm != "0640" {
		t.Errorf("expected permissions repaired to 0640, got: %s", actualPerm)
	}
}

// 9. Neither Before nor After -> CONFLICT
func TestExecutor_CAS_NeitherBeforeNorAfter_Conflict(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgsafe.conf")
	orig := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = confPath
	defer func() { domain.ManagedConfFilePath = orig }()

	_ = os.WriteFile(confPath, []byte("rogue content neither before nor after"), 0640)

	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_conf",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        confPath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString("initial planned before content"),
					Permissions: "0640",
				},
			},
		},
	}

	engine := &executor.Executor{Runner: &recordingRunner{}}

	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected conflict when file is neither before nor after")
	}
	if report.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected status blocked, got: %s", report.Status)
	}
}
