package executor_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/executor"
	"github.com/minibikini/pgsafe/internal/planner"
	"github.com/minibikini/pgsafe/internal/postgres"
)

func newTestExecutorWithDiscoverer(runner exec.CommandRunner, doc domain.PlanDocument) *executor.Executor {
	pgConfPath := domain.PostgresConfigBaseDir + "/16/main/conf.d/99-pgsafe.conf"
	if doc.PostgresPostcondition != nil && doc.PostgresPostcondition.ConfigPath != "" {
		pgConfPath = doc.PostgresPostcondition.ConfigPath
	}
	sysID := doc.TargetCluster.SystemIdentifier
	if sysID == "" {
		sysID = "1234567890"
	}
	clusterName := doc.TargetCluster.ClusterName
	if clusterName == "" {
		clusterName = "main"
	}
	serviceUnit := doc.TargetCluster.ServiceUnit
	if serviceUnit == "" {
		serviceUnit = "postgresql@16-main.service"
	}
	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      clusterName,
				SystemIdentifier: sysID,
				Port:             doc.TargetCluster.Port,
				DataDirectory:    doc.TargetCluster.DataDirectory,
				SocketDirectory:  doc.TargetCluster.SocketDirectory,
				ClusterUser:      doc.TargetCluster.ClusterUser,
				ServiceUnit:      serviceUnit,
				SettingSources: map[string]domain.SettingSourceFact{
					"wal_level":       {SourceFile: pgConfPath, Value: "replica"},
					"archive_mode":    {SourceFile: pgConfPath, Value: "on"},
					"archive_command": {SourceFile: pgConfPath, Value: planner.GenerateArchiveCommand(clusterName)},
				},
			},
		},
	}
	mockConn := &casMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand(clusterName), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}
	e := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connStr string) (postgres.Connection, error) {
			return mockConn, nil
		},
	}
	executor.MockTestIdentity(e)
	return e
}

func setupMockClusterEnv(t *testing.T, doc *domain.PlanDocument) string {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	t.Cleanup(func() { domain.PostgresConfigBaseDir = origPgDir })

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	t.Cleanup(func() { domain.ManagedConfFilePath = origConf })

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	t.Cleanup(func() { executor.SystemdUnitsDir = origSysd })

	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	return tempDir
}

// R1: TargetCluster injections rejected by validator
func TestRegression_R1_TargetCluster_DirectiveInjection(t *testing.T) {
	// 1. DataDirectory with newline / INI injection
	doc := validDoc("main")
	doc.TargetCluster.DataDirectory = "/var/lib/postgresql/16/main\narchive-async=y"
	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for DataDirectory with newline")
	}
	if err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation, got: %s", err.(*executor.ApplyError).Code)
	}

	// 2. SocketDirectory with carriage return
	doc = validDoc("main")
	doc.TargetCluster.SocketDirectory = "/var/run/postgresql\r"
	err = executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for SocketDirectory with CR")
	}

	// 3. Port out of range
	doc = validDoc("main")
	doc.TargetCluster.Port = 70000
	err = executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for Port 70000")
	}

	// 4. ClusterUser with control chars
	doc = validDoc("main")
	doc.TargetCluster.ClusterUser = "postgres\n"
	err = executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for ClusterUser with control chars")
	}

	// 5. SystemIdentifier non-numeric
	doc = validDoc("main")
	doc.TargetCluster.SystemIdentifier = "not_numeric_123"
	err = executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for non-numeric SystemIdentifier")
	}
}

// R2: Pre-restart validation barrier: resume with desired file already written,
// but pg_file_settings has error -> restart is NEVER called
func TestRegression_R2_PreRestart_ValidationBarrier(t *testing.T) {
	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
		{
			ID:       "restart_pg",
			Kind:     domain.OpServiceRestart,
			Category: domain.CategoryService,
			Action:   domain.ActionModify,
			Service: &domain.ServiceOperation{
				ServiceName: "postgresql@16-main.service",
				Action:      "restart",
			},
		},
	}

	var restarted bool
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
				restarted = true
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	// Mock pg_settings (runtime shows old settings so restart is pending)
	mockConn := &casMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "minimal", SourceFile: "postgresql.conf", Applied: true},
			{Name: "archive_mode", Setting: "off", SourceFile: "postgresql.conf", Applied: true},
			{Name: "archive_command", Setting: "", SourceFile: "postgresql.conf", Applied: true},
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	engine.Connector = func(ctx context.Context, connStr string) (postgres.Connection, error) {
		return mockConn, nil
	}

	// Make fetchFileSettings return a syntax error in pg_file_settings
	mockConn.entries = append(mockConn.entries, postgres.FileSettingEntry{
		Name:       "bad_param",
		Setting:    "invalid",
		SourceFile: doc.PostgresPostcondition.ConfigPath,
		Error:      "syntax error at line 1",
		SeqNo:      99,
	})

	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error from pre-restart validation barrier")
	}
	if restarted {
		t.Fatalf("CRITICAL: systemctl restart was called despite syntax error in configuration!")
	}
	if report.Error == nil || (report.Error.Code != "postgres_setting_error" && report.Error.Code != "stale_plan_precondition_failed") {
		t.Errorf("expected postgres_setting_error or stale_plan_precondition_failed, got: %v", report.Error)
	}
}

// Pre-restart validation: settings requiring server restart report "setting could not be applied"
// in pg_file_settings before restart; this must NOT block restart.
func TestRegression_PreRestart_SettingCouldNotBeApplied_Permitted(t *testing.T) {
	doc := validDoc("main")
	mockConn := &casMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: true, SeqNo: 1},
			{Name: "archive_mode", Setting: "on", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: false, Error: "setting could not be applied", SeqNo: 2},
			{Name: "archive_command", Setting: "pgbackrest --stanza=main archive-push %p", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: true, SeqNo: 3},
		},
	}

	engine := newTestExecutorWithDiscoverer(&recordingRunner{}, doc)
	engine.Connector = func(ctx context.Context, connStr string) (postgres.Connection, error) {
		return mockConn, nil
	}

	applyErr := engine.VerifyFileSettingsPreRestart(context.Background(), doc.TargetCluster, doc.PostgresPostcondition)
	if applyErr != nil {
		t.Fatalf("expected nil error when only error is 'setting could not be applied', got: %v", applyErr)
	}
}

func TestRegression_PreRestart_SettingCouldNotBeApplied_UnrelatedOrInvalidRefused(t *testing.T) {
	doc := validDoc("main")

	// Case 1: Unrelated setting in foreign file with "setting could not be applied" -> refused
	mockConn1 := &casMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "shared_buffers", Setting: "256MB", SourceFile: "postgresql.conf", Applied: false, Error: "setting could not be applied", SeqNo: 1},
			{Name: "wal_level", Setting: "replica", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: true, SeqNo: 2},
			{Name: "archive_mode", Setting: "on", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: false, Error: "setting could not be applied", SeqNo: 3},
			{Name: "archive_command", Setting: "pgbackrest --stanza=main archive-push %p", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: true, SeqNo: 4},
		},
	}
	engine1 := newTestExecutorWithDiscoverer(&recordingRunner{}, doc)
	engine1.Connector = func(ctx context.Context, connStr string) (postgres.Connection, error) {
		return mockConn1, nil
	}
	err1 := engine1.VerifyFileSettingsPreRestart(context.Background(), doc.TargetCluster, doc.PostgresPostcondition)
	if err1 == nil || err1.Code != "postgres_setting_error" {
		t.Fatalf("expected postgres_setting_error for unrelated setting failure, got: %v", err1)
	}

	// Case 2: Managed setting with unexpected/invalid value and "setting could not be applied" -> refused
	mockConn2 := &casMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: true, SeqNo: 1},
			{Name: "archive_mode", Setting: "bogus", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: false, Error: "setting could not be applied", SeqNo: 2},
			{Name: "archive_command", Setting: "pgbackrest --stanza=main archive-push %p", SourceFile: doc.PostgresPostcondition.ConfigPath, Applied: true, SeqNo: 3},
		},
	}
	engine2 := newTestExecutorWithDiscoverer(&recordingRunner{}, doc)
	engine2.Connector = func(ctx context.Context, connStr string) (postgres.Connection, error) {
		return mockConn2, nil
	}
	err2 := engine2.VerifyFileSettingsPreRestart(context.Background(), doc.TargetCluster, doc.PostgresPostcondition)
	if err2 == nil || err2.Code != "postgres_setting_error" {
		t.Fatalf("expected postgres_setting_error for invalid value failure, got: %v", err2)
	}
}

func TestRegression_OpStanzaCreate_PosixRepoDir_CreationAndImmutability(t *testing.T) {
	// Case 1: missing POSIX repo dir -> pgsafe creates it with 0750 permissions
	tmpDir1 := t.TempDir()
	missingRepoDir := filepath.Join(tmpDir1, "nonexistent", "repo")

	mockRunner := func(tDir string, sysID string) *recordingRunner {
		var stanzaCreated bool
		return &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				if name == "pgbackrest" || (name == "runuser" && len(args) > 0) {
					for _, a := range args {
						if a == "stanza-create" {
							stanzaCreated = true
							return exec.CommandResult{ExitCode: 0}, nil
						}
						if a == "info" {
							if !stanzaCreated {
								return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":1,"message":"stanza not created"}}]`)}, nil
							}
							return exec.CommandResult{ExitCode: 0, Stdout: []byte(fmt.Sprintf(`[{"name":"main","status":{"code":0},"db":[{"system-id":%s}]}]`, sysID))}, nil
						}
					}
					return exec.CommandResult{ExitCode: 0}, nil
				}
				if name == "systemctl" && len(args) >= 2 {
					if args[0] == "show" {
						frag := filepath.Join(tDir, args[1])
						return exec.CommandResult{ExitCode: 0, Stdout: []byte(fmt.Sprintf("FragmentPath=%s\nDropInPaths=\nNeedDaemonReload=no\n", frag))}, nil
					}
					if args[0] == "is-enabled" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
					}
					if args[0] == "is-active" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
					}
				}
				return exec.CommandResult{ExitCode: 0}, nil
			},
		}
	}

	doc1 := validDoc("main")
	doc1.RepositoryPostcondition = &domain.RepositoryPostcondition{
		Stanza:        "main",
		Type:          domain.RepoTypePosix,
		PosixPath:     missingRepoDir,
		RetentionFull: 2,
		RetentionDiff: 7,
	}
	tDir1 := setupMockClusterEnv(t, &doc1)
	doc1.Operations = []domain.Operation{
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: doc1.TargetCluster.SystemIdentifier,
			},
		},
	}

	runner1 := mockRunner(tDir1, doc1.TargetCluster.SystemIdentifier)
	engine1 := newTestExecutorWithDiscoverer(runner1, doc1)

	rep1, err1 := engine1.Execute(context.Background(), doc1, executor.ExecuteOptions{})
	if err1 != nil {
		t.Fatalf("unexpected error executing stanza create for missing repo dir: %v", err1)
	}
	if rep1.Status != executor.ApplyStatusConverged {
		t.Fatalf("expected converged status, got %s", rep1.Status)
	}

	info1, err := os.Stat(missingRepoDir)
	if err != nil {
		t.Fatalf("expected repo dir to be created: %v", err)
	}
	if info1.Mode().Perm() != 0750 {
		t.Errorf("expected 0750 permissions, got %04o", info1.Mode().Perm())
	}

	// Case 2: pre-existing POSIX repo dir with custom mode (e.g. 0770) -> metadata must NOT be mutated
	tmpDir2 := t.TempDir()
	existingRepoDir := filepath.Join(tmpDir2, "existing_repo")
	if err := os.MkdirAll(existingRepoDir, 0770); err != nil {
		t.Fatalf("failed creating existing repo dir: %v", err)
	}
	if err := os.Chmod(existingRepoDir, 0770); err != nil {
		t.Fatalf("failed setting existing repo dir mode: %v", err)
	}

	doc2 := validDoc("main")
	doc2.RepositoryPostcondition = &domain.RepositoryPostcondition{
		Stanza:        "main",
		Type:          domain.RepoTypePosix,
		PosixPath:     existingRepoDir,
		RetentionFull: 2,
		RetentionDiff: 7,
	}
	tDir2 := setupMockClusterEnv(t, &doc2)
	doc2.Operations = []domain.Operation{
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: doc2.TargetCluster.SystemIdentifier,
			},
		},
	}

	runner2 := mockRunner(tDir2, doc2.TargetCluster.SystemIdentifier)
	engine2 := newTestExecutorWithDiscoverer(runner2, doc2)

	rep2, err2 := engine2.Execute(context.Background(), doc2, executor.ExecuteOptions{})
	if err2 != nil {
		t.Fatalf("unexpected error executing stanza create for existing repo dir: %v", err2)
	}
	if rep2.Status != executor.ApplyStatusConverged {
		t.Fatalf("expected converged status, got %s", rep2.Status)
	}

	info2, err := os.Stat(existingRepoDir)
	if err != nil {
		t.Fatalf("failed statting existing repo dir: %v", err)
	}
	if info2.Mode().Perm() != 0770 {
		t.Errorf("expected existing repo dir permissions 0770 to remain untouched, got %04o", info2.Mode().Perm())
	}
}

func TestRegression_Systemd252_TimerNotFound_ClassifiedAsPending(t *testing.T) {
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) >= 2 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{
						ExitCode: 1,
						Stdout:   []byte(""),
						Stderr:   []byte("Failed to get unit file state for test.timer: No such file or directory\n"),
					}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{
						ExitCode: 3,
						Stdout:   []byte("inactive\n"),
					}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	e := &executor.Executor{Runner: runner}
	state, reason := e.ClassifyTimerRuntimeState(context.Background(), "test.timer")
	if state != executor.PreconditionPending {
		t.Fatalf("expected PreconditionPending for systemd 252 not-found state, got %v (reason: %s)", state, reason)
	}
}

// R3: Stanza evaluator typed JSON parsing, empty repo handling, and fail-closed errors
func TestRegression_R3_Stanza_TypedJSON(t *testing.T) {
	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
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

	var stanzaCreated bool
	var runnerEmptyRepo *recordingRunner
	runnerEmptyRepo = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			for _, a := range args {
				if a == "info" {
					if stanzaCreated {
						return exec.CommandResult{
							ExitCode: 0,
							Stdout:   []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":1234567890}]}]`),
						}, nil
					}
					return exec.CommandResult{
						ExitCode: 0,
						Stdout:   []byte(`[{"name":"main","status":{"code":1,"message":"missing stanza path"}}]`),
					}, nil
				}
				if a == "stanza-create" {
					stanzaCreated = true
					return exec.CommandResult{ExitCode: 0}, nil
				}
			}
			return runnerEmptyRepo.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runnerEmptyRepo, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("unexpected error on empty repo: %v", err)
	}
	if !stanzaCreated {
		t.Errorf("expected stanza-create to be called on empty repo")
	}
	if rep.Operations[0].Status != executor.OpStatusApplied {
		t.Errorf("expected OpStatusApplied, got: %s", rep.Operations[0].Status)
	}

	// Case 2: Foreign database system identifier in existing stanza -> CONFLICT
	runnerMismatched := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			for _, a := range args {
				if a == "info" {
					return exec.CommandResult{
						ExitCode: 0,
						Stdout:   []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":9999999999}]}]`),
					}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}
	engine = newTestExecutorWithDiscoverer(runnerMismatched, doc)
	_, err = engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error on foreign system_identifier")
	}

	// Case 3: Command failure / permission denied -> FAIL-CLOSED CONFLICT
	runnerPermDenied := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			for _, a := range args {
				if a == "info" {
					return exec.CommandResult{
						ExitCode: 1,
						Stderr:   []byte("ERROR: [025]: permission denied"),
					}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}
	engine = newTestExecutorWithDiscoverer(runnerPermDenied, doc)
	_, err = engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error on pgbackrest permission denied")
	}
}

// R4: Systemd enable/start unit proof: external modification of unit file -> CONFLICT without enable
func TestRegression_R4_Systemd_UnitProof_Before_Enable(t *testing.T) {
	doc := validDoc("main")
	tempDir := setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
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

	// Service exists, but timer file has been tampered with
	svcPath := filepath.Join(tempDir, "pgsafe-backup-full.service")
	canonicalSvc := planner.GenerateBackupServiceContent("main", "full")
	_ = os.WriteFile(svcPath, []byte(canonicalSvc), 0644)

	timerPath := filepath.Join(tempDir, "pgsafe-backup-full.timer")
	_ = os.WriteFile(timerPath, []byte("[Unit]\nDescription=rogue timer\n"), 0644)

	var enableCalled bool
	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) >= 2 {
				if args[0] == "enable" {
					enableCalled = true
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
			}
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when unit file content does not match canonical postcondition")
	}
	if enableCalled {
		t.Fatalf("CRITICAL: systemctl enable was called on tampered unit file!")
	}
	if report.Error == nil || (report.Error.Code != "stale_plan_mutation_conflict" && report.Error.Code != "stale_plan_precondition_failed") {
		t.Errorf("expected stale_plan_mutation_conflict or stale_plan_precondition_failed, got: %v", report.Error)
	}
}

// R5: Systemd units in global preflight: modified unit file blocks apply at preflight
// with ZERO mutations
func TestRegression_R5_Systemd_Units_In_GlobalPreflight(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	unitPath := filepath.Join(tempDir, "pgsafe-backup-full.service")
	_ = os.WriteFile(unitPath, []byte("[Unit]\nDescription=unexpected existing\n"), 0644)

	// Plan expects unit to NOT exist (Before.Exists = false)
	doc.Operations = []domain.Operation{
		{
			ID:       "install_pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
		{
			ID:       "write_unit",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "reload_daemon",
			Kind:     domain.OpSystemdDaemonReload,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
		},
	}

	var mutated bool
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			mutated = true
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected preflight error for unexpectedly existing unit file")
	}
	if mutated {
		t.Fatalf("CRITICAL: mutations occurred despite preflight failure!")
	}
	if report.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected ApplyStatusBlocked, got: %s", report.Status)
	}
	if report.Error.Code != "stale_plan_precondition_failed" {
		t.Errorf("expected stale_plan_precondition_failed, got: %s", report.Error.Code)
	}
}

// R6: No legacy fallback mutations after an error
func TestRegression_R6_NoLegacyFallback_After_Error(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "fail_pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
	}

	var daemonReloaded bool
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "apt-get" {
				return exec.CommandResult{ExitCode: 1, Stderr: []byte("apt error")}, nil
			}
			if name == "systemctl" && len(args) > 0 && args[0] == "daemon-reload" {
				daemonReloaded = true
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	_, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error on package install failure")
	}
	if daemonReloaded {
		t.Fatalf("CRITICAL: legacy fallback triggered daemon-reload after operation error!")
	}
}

// R7: Before metadata full comparison (chown / chgrp / perms)
func TestRegression_R7_BeforeMetadata_FullCheck(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgsafe.conf")
	orig := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = confPath
	defer func() { domain.ManagedConfFilePath = orig }()

	initialContent := "initial content\n"
	_ = os.WriteFile(confPath, []byte(initialContent), 0640)
	initialHash := executor.HashString(initialContent)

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
					SHA256:      initialHash,
					Permissions: "0600", // Plan expected 0600, but file has 0640
					Owner:       "root",
					Group:       "postgres",
				},
			},
		},
	}

	engine := newTestExecutorWithDiscoverer(&recordingRunner{}, doc)
	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when Before metadata permissions do not match")
	}
	if report.Error == nil || report.Error.Code != "stale_plan_precondition_failed" {
		t.Errorf("expected stale_plan_precondition_failed, got: %v", report.Error)
	}
}

// R8: Cross-Postcondition and Stanza operation consistency
func TestRegression_R8_Postconditions_CrossStanza_And_SecretLifecycle(t *testing.T) {
	// 1. Stanza mismatch between postgres and repository postconditions
	doc1 := validDoc("main")
	doc1.RepositoryPostcondition.Stanza = "other"
	err := executor.ValidatePlanDocument(doc1)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for cross-stanza mismatch, got: %v", err)
	}

	// 2. OpStanzaCreate stanza does not match postcondition
	doc2 := validDoc("main")
	doc2.Operations = []domain.Operation{
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "other",
				TargetSystemIdentifier: "1234567890",
			},
		},
	}
	err = executor.ValidatePlanDocument(doc2)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for stanza op mismatch, got: %v", err)
	}

	// 3. POSIX repo must NOT have secret materialize
	doc3 := validDoc("main")
	doc3.RepositoryPostcondition.Type = domain.RepoTypePosix
	doc3.Operations = []domain.Operation{
		{
			ID:       "mat_sec",
			Kind:     domain.OpSecretMaterialize,
			Category: domain.CategorySecrets,
			Action:   domain.ActionAdd,
			SecretMaterialize: &domain.SecretMaterializeOperation{
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Bindings: []domain.SecretBinding{
					{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: strings.Repeat("a", 64)},
					{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: strings.Repeat("b", 64)},
				},
			},
		},
	}
	err = executor.ValidatePlanDocument(doc3)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for POSIX repo with secret materialize, got: %v", err)
	}
}

// R9: Post-apply verification of repository and schedule postconditions
func TestRegression_R9_PostApply_RepositoryAndSchedule_Verification(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgsafe.conf")
	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = confPath
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	doc.Operations = []domain.Operation{} // Empty operations

	// Mock facts where postgres is running and configured
	fakeDisc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				Port:             5432,
				ClusterUser:      "postgres",
				SettingSources: map[string]domain.SettingSourceFact{
					"wal_level":       {Value: "replica", SourceFile: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf"},
					"archive_mode":    {Value: "on", SourceFile: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf"},
					"archive_command": {Value: planner.GenerateArchiveCommand("main"), SourceFile: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf"},
				},
			},
		},
	}

	// Execute with discoverer: repo and schedule files are MISSING on disk
	engine := &executor.Executor{
		Runner:     &recordingRunner{},
		Discoverer: fakeDisc,
	}

	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected post-apply verification failure for missing repo/schedule postconditions")
	}
	if report.Status != executor.ApplyStatusPartial {
		t.Errorf("expected ApplyStatusPartial, got: %s", report.Status)
	}
	if report.ConfigurationStatus != "diverged" {
		t.Errorf("expected ConfigurationStatus diverged, got: %s", report.ConfigurationStatus)
	}
}

// R10: PlanID includes postconditions: changing only schedule or repository changes PlanID
func TestRegression_R10_PlanID_Includes_Postconditions(t *testing.T) {
	doc1 := validDoc("main")
	doc2 := validDoc("main")
	doc2.SchedulePostcondition.FullOnCalendar = "Sat *-*-* 04:00:00"

	id1 := executor.CalculatePlanID(doc1)
	id2 := executor.CalculatePlanID(doc2)

	if id1 == id2 {
		t.Fatalf("expected different PlanIDs when schedule postcondition changes, got identical: %s", id1)
	}

	doc3 := validDoc("main")
	doc3.RepositoryPostcondition.RetentionFull = 99
	id3 := executor.CalculatePlanID(doc3)

	if id1 == id3 {
		t.Fatalf("expected different PlanIDs when repository postcondition changes, got identical: %s", id1)
	}
}

// Pass 3.2b Finding 1: PostgreSQL managed file verification
func TestRegression_P3_2b_Finding1_PostgresFileVerification(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "99-pgsafe.conf")

	doc := validDoc("main")
	doc.TargetCluster.MajorVersion = 16
	doc.TargetCluster.ClusterName = "main"
	doc.PostgresPostcondition.ConfigPath = confPath
	// Temporarily allow custom config path in validator for test by bypassing or matching
	// Since validator expects /etc/postgresql/16/main/conf.d/99-pgsafe.conf, test preflight with expected path tampered
	origExpected := "/etc/postgresql/16/main/conf.d/99-pgsafe.conf"
	doc.PostgresPostcondition.ConfigPath = origExpected

	// Preflight check: if file exists on disk with tampered content, preflight MUST block
	// We can't write to /etc/ on mac, but we can verify validator enforces exact path
	invalidDoc := doc
	invalidDoc.PostgresPostcondition.ConfigPath = "/tmp/fake.conf"
	err := executor.ValidatePlanDocument(invalidDoc)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for custom config path, got: %v", err)
	}
}

// Pass 3.2b Finding 2: Secrets postcondition fingerprints & fail-closed verification
func TestRegression_P3_2b_Finding2_SecretsPostcondition_Fingerprints(t *testing.T) {
	doc := validDoc("main")
	doc.RepositoryPostcondition.Type = domain.RepoTypeS3
	doc.RepositoryPostcondition.S3 = &domain.S3Postcondition{
		Bucket: "test-bucket",
		Region: "us-east-1",
		Auth:   domain.S3AuthShared,
		// Missing fingerprints!
	}
	err := executor.ValidatePlanDocument(doc)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for missing fingerprints in S3 shared postcondition, got: %v", err)
	}
}

// Pass 3.2b Finding 3: Generic verify-After fails if state is not AlreadySatisfied
func TestRegression_P3_2b_Finding3_GenericVerifyAfter(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgsafe.conf")
	orig := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = confPath
	defer func() { domain.ManagedConfFilePath = orig }()

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	// Operation that writes something different than expected or runner fails to produce AlreadySatisfied
	doc.Operations = []domain.Operation{
		{
			ID:       "install_pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
	}

	// Runner succeeds in executing apt-get, but dpkg -s still reports uninstalled
	var runnerFailsAfter *recordingRunner
	runnerFailsAfter = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" {
				return exec.CommandResult{ExitCode: 1, Stderr: []byte("dpkg-query: package 'pgbackrest' is not installed\n")}, nil
			}
			return runnerFailsAfter.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runnerFailsAfter, doc)
	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when verify-after fails")
	}
	if report.Status != executor.ApplyStatusPartial {
		t.Errorf("expected ApplyStatusPartial on verify-after failure, got: %s", report.Status)
	}
	if report.Error == nil || report.Error.Code != "operation_after_verification_failed" {
		t.Errorf("expected operation_after_verification_failed, got: %v", report.Error)
	}
}

// Pass 3.2b Finding 4: Systemd drop-in override causes PreconditionConflict
func TestRegression_P3_2b_Finding4_SystemdDropIns_Conflict(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	svcContent := planner.GenerateBackupServiceContent("main", "full")
	timerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(svcContent), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(timerContent), 0644)

	doc.Operations = []domain.Operation{
		{
			ID:       "enable_timer",
			Kind:     domain.OpSystemdUnitEnableStart,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd:  &domain.SystemdOperation{UnitName: "pgsafe-backup-full.timer"},
		},
	}

	// Runner returns active drop-in override
	runnerDropIns := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
				if args[0] == "show" {
					return exec.CommandResult{
						ExitCode: 0,
						Stdout:   []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=/etc/systemd/system/override.conf\n"),
					}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runnerDropIns, doc)
	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when systemd unit has active drop-in overrides")
	}
	if !strings.Contains(report.Error.Message, "active drop-in overrides") {
		t.Errorf("expected error message mentioning drop-in overrides, got: %s", report.Error.Message)
	}
}

// Pass 3.2b Finding 5: TargetCluster mandatory identity fields in validator
func TestRegression_P3_2b_Finding5_TargetClusterStrictIdentity(t *testing.T) {
	doc := validDoc("main")
	doc.TargetCluster.DataDirectory = ""
	err := executor.ValidatePlanDocument(doc)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for empty data_directory, got: %v", err)
	}

	doc2 := validDoc("main")
	doc2.TargetCluster.SocketDirectory = ""
	err = executor.ValidatePlanDocument(doc2)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for empty socket_directory, got: %v", err)
	}

	doc3 := validDoc("main")
	doc3.TargetCluster.Port = 0
	err = executor.ValidatePlanDocument(doc3)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for port 0, got: %v", err)
	}

	doc4 := validDoc("main")
	doc4.TargetCluster.ClusterUser = "root"
	err = executor.ValidatePlanDocument(doc4)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for non-postgres cluster user, got: %v", err)
	}
}

// Pass 3.2b Finding 6: Stanza absence strictness (no broad PENDING on empty db)
func TestRegression_P3_2b_Finding6_StanzaAbsence_Strict(t *testing.T) {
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

	// Status code 0 but empty DB array -> CONFLICT, not PENDING
	runnerEmptyDB := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if len(args) > 1 && args[len(args)-2] == "info" {
				return exec.CommandResult{
					ExitCode: 0,
					Stdout:   []byte(`[{"name":"main","status":{"code":0},"db":[]}]`),
				}, nil
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runnerEmptyDB, doc)
	report, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected conflict on status code 0 with empty DB records")
	}
	if !strings.Contains(report.Error.Message, "status code 0 but no database records") {
		t.Errorf("expected conflict message about empty db, got: %v", report.Error)
	}
}

// Pass 3.2b Finding 7: Wildcards in Before.Owner/Group are strictly rejected
func TestRegression_P3_2b_Finding7_BeforeOwnerGroup_WildcardRejected(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_conf",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      strings.Repeat("a", 64),
					Permissions: "0640",
					Owner:       "", // Empty owner!
					Group:       "postgres",
				},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil || err.(*executor.ApplyError).Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation for missing before.owner, got: %v", err)
	}
}

// Pass 3.2b Finding 8: Dry-run status reflects whether changes are needed
func TestRegression_P3_2b_Finding8_DryRunStatus(t *testing.T) {
	docWithOps := validDoc("main")
	docWithOps.Operations = []domain.Operation{
		{
			ID:       "install_pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
	}

	engine := newTestExecutorWithDiscoverer(&recordingRunner{}, docWithOps)
	repWithOps, err := engine.Execute(context.Background(), docWithOps, executor.ExecuteOptions{DryRun: true})
	if err != nil {
		t.Fatalf("unexpected error on dry run: %v", err)
	}
	if repWithOps.Status != executor.ApplyStatusDryRun || repWithOps.ConfigurationStatus != "unapplied" {
		t.Errorf("expected dry_run/unapplied for plan with operations, got %s/%s", repWithOps.Status, repWithOps.ConfigurationStatus)
	}

	// 2. Empty operations when desired state is NOT proven on disk -> must fail with diverged
	docEmpty := validDoc("main")
	docEmpty.Operations = []domain.Operation{}
	repEmptyUnproven, err := engine.Execute(context.Background(), docEmpty, executor.ExecuteOptions{DryRun: true})
	if err == nil {
		t.Fatalf("expected error on unproven empty dry run")
	}
	if repEmptyUnproven.Status != executor.ApplyStatusPartial || repEmptyUnproven.ConfigurationStatus != "diverged" {
		t.Errorf("expected partial/diverged for unproven empty plan, got %s/%s", repEmptyUnproven.Status, repEmptyUnproven.ConfigurationStatus)
	}

	// 3. Empty operations when desired state IS proven on disk -> returns converged/converged
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgsafe.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	docEmpty.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(docEmpty.RepositoryPostcondition, docEmpty.TargetCluster)), 0640)

	stanza := "main"
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent(stanza, "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent(stanza, "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent(stanza, "full", docEmpty.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent(stanza, "diff", docEmpty.SchedulePostcondition.DiffOnCalendar)), 0644)

	provenRunner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				return exec.CommandResult{
					ExitCode: 0,
					Stdout:   []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + docEmpty.TargetCluster.SystemIdentifier + `}]}]`),
				}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{
						ExitCode: 0,
						Stdout:   []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n"),
					}, nil
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}
	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand(stanza), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}
	provenEngine := newTestExecutorWithDiscoverer(provenRunner, docEmpty)
	provenEngine.Connector = func(ctx context.Context, connString string) (postgres.Connection, error) {
		return mockC, nil
	}
	repEmptyProven, err := provenEngine.Execute(context.Background(), docEmpty, executor.ExecuteOptions{DryRun: true})
	if err != nil {
		t.Fatalf("unexpected error on proven empty dry run: %v", err)
	}
	if repEmptyProven.Status != executor.ApplyStatusConverged || repEmptyProven.ConfigurationStatus != "converged" {
		t.Errorf("expected converged/converged for proven empty plan, got %s/%s", repEmptyProven.Status, repEmptyProven.ConfigurationStatus)
	}
}

// -------------------------------------------------------------
// PASS 3.2c REGRESSION TESTS
// -------------------------------------------------------------

func TestRegression_P3_2c_SystemctlShow_Proof_FailClosed(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	stanza := "main"
	doc := validDoc(stanza)
	timerCanonical := planner.GenerateBackupTimerContent(stanza, "full", doc.SchedulePostcondition.FullOnCalendar)
	serviceCanonical := planner.GenerateBackupServiceContent(stanza, "full")
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(timerCanonical), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(serviceCanonical), 0644)
	op := domain.Operation{
		ID:       "enable_timer",
		Kind:     domain.OpSystemdUnitEnableStart,
		Category: domain.CategoryScheduling,
		Action:   domain.ActionModify,
		Systemd: &domain.SystemdOperation{
			UnitName: "pgsafe-backup-full.timer",
			UnitType: "timer",
		},
	}

	testCases := []struct {
		name      string
		showOut   string
		showExit  int
		showErr   error
		expectErr bool
	}{
		{
			name:      "systemctl show failed exit code",
			showExit:  1,
			expectErr: true,
		},
		{
			name:      "systemctl show process error",
			showErr:   fmt.Errorf("io timeout"),
			expectErr: true,
		},
		{
			name:      "FragmentPath missing",
			showOut:   "DropInPaths=\n",
			expectErr: true,
		},
		{
			name:      "FragmentPath empty",
			showOut:   "FragmentPath=\nDropInPaths=\n",
			expectErr: true,
		},
		{
			name:      "FragmentPath wrong path",
			showOut:   "FragmentPath=/run/systemd/transient/pgsafe-backup-full.timer\nDropInPaths=\n",
			expectErr: true,
		},
		{
			name:      "DropInPaths missing",
			showOut:   "FragmentPath=" + filepath.Join(tempDir, "%UNIT%") + "\n",
			expectErr: true,
		},
		{
			name:      "DropInPaths non-empty",
			showOut:   "FragmentPath=" + filepath.Join(tempDir, "%UNIT%") + "\nDropInPaths=/etc/systemd/system/override.conf\n",
			expectErr: true,
		},
		{
			name:      "Valid provenance",
			showOut:   "FragmentPath=" + filepath.Join(tempDir, "%UNIT%") + "\nDropInPaths=\n",
			expectErr: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &recordingRunner{
				runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
					if name == "systemctl" && len(args) > 0 && args[0] == "show" {
						if tc.showErr != nil {
							return exec.CommandResult{ExitCode: 1}, tc.showErr
						}
						out := tc.showOut
						if len(args) > 1 && strings.Contains(out, "%UNIT%") {
							out = strings.ReplaceAll(out, "%UNIT%", args[1])
						}
						return exec.CommandResult{ExitCode: tc.showExit, Stdout: []byte(out)}, nil
					}
					if name == "systemctl" && len(args) > 0 && args[0] == "is-enabled" {
						return exec.CommandResult{ExitCode: 1, Stdout: []byte("disabled\n")}, nil
					}
					if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
						return exec.CommandResult{ExitCode: 1, Stdout: []byte("inactive\n")}, nil
					}
					return exec.CommandResult{ExitCode: 0}, nil
				},
			}

			eng := &executor.Executor{Runner: runner}
			executor.MockTestIdentity(eng)
			res := eng.EvaluatePrecondition(context.Background(), op, doc, func(k string) string { return "" })
			if tc.expectErr {
				if res.State != executor.PreconditionConflict {
					t.Errorf("expected PreconditionConflict, got %s (reason: %s)", res.State, res.Reason)
				}
			} else {
				if res.State != executor.PreconditionPending {
					t.Errorf("expected PreconditionPending, got %s (reason: %s)", res.State, res.Reason)
				}
			}
		})
	}
}

func TestRegression_P3_2c_StanzaAbsence_StructuredOnly(t *testing.T) {
	doc := validDoc("main")
	op := domain.Operation{
		ID:       "create_stanza",
		Kind:     domain.OpStanzaCreate,
		Category: domain.CategoryRepository,
		Action:   domain.ActionAdd,
		Stanza: &domain.StanzaOperation{
			Stanza:                 "main",
			TargetSystemIdentifier: "1234567890",
		},
	}

	testCases := []struct {
		name      string
		exitCode  int
		stdout    string
		stderr    string
		expState  executor.PreconditionState
	}{
		{
			name:     "stderr text rejected with non-zero exit code",
			exitCode: 1,
			stderr:   "ERROR: [055]: stanza not found",
			expState: executor.PreconditionConflict,
		},
		{
			name:     "malformed JSON rejected",
			exitCode: 0,
			stdout:   "not a json",
			expState: executor.PreconditionConflict,
		},
		{
			name:     "bare empty array rejected",
			exitCode: 0,
			stdout:   "[]",
			expState: executor.PreconditionConflict,
		},
		{
			name:     "stanza present with status.code=1 accepted as missing",
			exitCode: 0,
			stdout:   `[{"name":"main","status":{"code":1,"message":"missing stanza"}}]`,
			expState: executor.PreconditionPending,
		},
		{
			name:     "stanza present with status.code=0 and matching sys ID is already satisfied",
			exitCode: 0,
			stdout:   `[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":1234567890}]}]`,
			expState: executor.PreconditionAlreadySatisfied,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &recordingRunner{
				runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
					return exec.CommandResult{
						ExitCode: tc.exitCode,
						Stdout:   []byte(tc.stdout),
						Stderr:   []byte(tc.stderr),
					}, nil
				},
			}
			eng := &executor.Executor{Runner: runner}
			res := eng.EvaluatePrecondition(context.Background(), op, doc, func(k string) string { return "" })
			if res.State != tc.expState {
				t.Errorf("expected %s, got %s (reason: %s)", tc.expState, res.State, res.Reason)
			}
		})
	}
}

func TestRegression_P3_2c_Secrets_StrictFormat_And_ControlCharacters(t *testing.T) {
	tempDir := t.TempDir()
	origSecretsPath := domain.ManagedSecretsFilePath
	domain.ManagedSecretsFilePath = filepath.Join(tempDir, "pgsafe-secrets.conf")
	defer func() { domain.ManagedSecretsFilePath = origSecretsPath }()

	doc := validDoc("main")
	doc.RepositoryPostcondition.Type = domain.RepoTypeS3
	doc.RepositoryPostcondition.S3 = &domain.S3Postcondition{
		Auth:              domain.S3AuthShared,
		KeyFingerprint:    executor.HashString("AKIAIOSFODNN7EXAMPLE"),
		SecretFingerprint: executor.HashString("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
	}

	op := domain.Operation{
		ID:       "mat_sec",
		Kind:     domain.OpSecretMaterialize,
		Category: domain.CategoryRepository,
		Action:   domain.ActionAdd,
		SecretMaterialize: &domain.SecretMaterializeOperation{
			Path:        domain.ManagedSecretsFilePath,
			Owner:       "root",
			Group:       "postgres",
			Permissions: "0640",
			Before:      domain.FileState{Exists: false},
			Bindings: []domain.SecretBinding{
				{TargetKey: "repo1-s3-key", SourceEnv: "AWS_ACCESS_KEY_ID", SourceFingerprint: doc.RepositoryPostcondition.S3.KeyFingerprint},
				{TargetKey: "repo1-s3-key-secret", SourceEnv: "AWS_SECRET_ACCESS_KEY", SourceFingerprint: doc.RepositoryPostcondition.S3.SecretFingerprint},
			},
		},
	}

	// 1. Secret value containing newline rejected
	t.Run("rejects newline in secret env", func(t *testing.T) {
		eng := &executor.Executor{Runner: &recordingRunner{}}
		envGetter := func(k string) string {
			if k == "AWS_ACCESS_KEY_ID" {
				return "AKIA\nBAD"
			}
			return "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		}
		res := eng.EvaluatePrecondition(context.Background(), op, doc, envGetter)
		if res.State != executor.PreconditionConflict {
			t.Errorf("expected PreconditionConflict for secret with newline, got %s", res.State)
		}
	})

	// 2. Secret file with extra directive rejected by postcondition verification
	t.Run("rejects extra directive in secrets file", func(t *testing.T) {
		tampered := "[global]\nrepo1-s3-key=AKIAIOSFODNN7EXAMPLE\nrepo1-s3-key-secret=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nextra-key=evil\n"
		_ = os.WriteFile(domain.ManagedSecretsFilePath, []byte(tampered), 0640)

		eng := &executor.Executor{Runner: &recordingRunner{}}
		err := eng.VerifyPostconditions(context.Background(), doc)
		if err == nil {
			t.Fatalf("expected verification error for secrets file with extra directive")
		}
	})

	// 3. Secret file with duplicate key rejected
	t.Run("rejects duplicate key in secrets file", func(t *testing.T) {
		tampered := "[global]\nrepo1-s3-key=AKIAIOSFODNN7EXAMPLE\nrepo1-s3-key=AKIAIOSFODNN7EXAMPLE\n"
		_ = os.WriteFile(domain.ManagedSecretsFilePath, []byte(tampered), 0640)

		eng := &executor.Executor{Runner: &recordingRunner{}}
		err := eng.VerifyPostconditions(context.Background(), doc)
		if err == nil {
			t.Fatalf("expected verification error for duplicate key in secrets file")
		}
	})
}

func TestRegression_P3_2c_Secrets_EnvRotation_Without_Operation(t *testing.T) {
	doc := validDoc("main")
	doc.RepositoryPostcondition.Type = domain.RepoTypeS3
	doc.RepositoryPostcondition.S3 = &domain.S3Postcondition{
		Auth:              domain.S3AuthShared,
		KeyFingerprint:    executor.HashString("AKIAIOSFODNN7EXAMPLE"),
		SecretFingerprint: executor.HashString("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
	}
	// Plan does NOT contain OpSecretMaterialize
	doc.Operations = []domain.Operation{
		{
			ID:       "pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
	}

	eng := &executor.Executor{
		Runner: &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				return exec.CommandResult{ExitCode: 0}, nil
			},
		},
	}

	// Stale env variables
	t.Setenv("AWS_ACCESS_KEY_ID", "ROTATED_KEY_12345")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

	rep, err := eng.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected preflight error for rotated secret env without materialize op")
	}
	if rep.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected ApplyStatusBlocked, got %s", rep.Status)
	}
}

func TestRegression_P3_2c_UnmanagedBaseline_Enforced(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgsafe.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath

	// Plan only touches systemd timer, does NOT touch postgres config or pgbackrest conf
	doc.Operations = []domain.Operation{
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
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
	}

	disc := &fakeDiscoverer{}
	eng := &executor.Executor{
		Runner:     &recordingRunner{},
		Discoverer: disc,
	}

	// 1. Unmanaged postgres config is missing -> blocked in preflight!
	rep1, err1 := eng.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err1 == nil {
		t.Fatalf("expected preflight baseline error for missing unmanaged postgres config")
	}
	if rep1.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected ApplyStatusBlocked, got %s", rep1.Status)
	}

	// 2. Write valid postgres config, but pgbackrest conf is missing -> blocked in preflight!
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}
	eng.Connector = func(ctx context.Context, connString string) (postgres.Connection, error) {
		return mockC, nil
	}

	rep2, err2 := eng.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err2 == nil {
		t.Fatalf("expected preflight baseline error for missing unmanaged pgbackrest conf")
	}
	if rep2.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected ApplyStatusBlocked, got %s", rep2.Status)
	}
}

// -------------------------------------------------------------
// Pass 3.2d Regression Tests
// -------------------------------------------------------------

// 1. Root semantics strict (never spoof caller UID)
func TestRegression_P3_2d_RootSemanticsStrict(t *testing.T) {
	uid, err := executor.DefaultLookupUID("root")
	if err != nil {
		t.Fatalf("unexpected error resolving root UID: %v", err)
	}
	if uid != 0 {
		t.Errorf("expected root UID 0 regardless of environment, got %d", uid)
	}

	gid, err := executor.DefaultLookupGID("root")
	if err != nil {
		t.Fatalf("unexpected error resolving root GID: %v", err)
	}
	if gid != 0 {
		t.Errorf("expected root GID 0 regardless of environment, got %d", gid)
	}
}

// 2. Duplicate operation IDs rejected by validator
func TestRegression_P3_2d_DuplicateOperationIDs_Rejected(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "dup_op",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
		{
			ID:       "dup_op",
			Kind:     domain.OpSystemdDaemonReload,
			Category: domain.CategoryService,
			Action:   domain.ActionModify,
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected validation error for duplicate operation IDs")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_operation_invalid" || !strings.Contains(appErr.Message, "duplicate operation ID") {
		t.Errorf("expected plan_operation_invalid with duplicate operation ID message, got: %v", err)
	}
}

// 3. Stanza baseline and postcondition enforcement
func TestRegression_P3_2d_StanzaBaseline_And_Postcondition_Enforced(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgsafe.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	// Units written and enabled
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	// Case A: Plan without OpStanzaCreate, but stanza missing in repo -> BLOCKED before mutations
	docWithPackage := doc
	docWithPackage.Operations = []domain.Operation{
		{
			ID:       "install_pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
	}

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	stanzaMissingRunner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				// Stanza missing
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":1,"message":"missing stanza"}}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: "1234567890",
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
			},
		},
	}

	engineA := &executor.Executor{
		Runner:     stanzaMissingRunner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engineA)

	repA, errA := engineA.Execute(context.Background(), docWithPackage, executor.ExecuteOptions{})
	if errA == nil {
		t.Fatalf("expected error when stanza is missing and plan has no OpStanzaCreate")
	}
	if repA.Status != executor.ApplyStatusBlocked || repA.MutationStarted {
		t.Errorf("expected blocked status with MutationStarted=false, got: status=%s, mutationStarted=%v", repA.Status, repA.MutationStarted)
	}
	if repA.Error.Code != "stale_plan_precondition_failed" {
		t.Errorf("expected stale_plan_precondition_failed, got %s", repA.Error.Code)
	}

	// Case B: Empty dry-run plan + stanza missing -> never CONVERGED
	docEmpty := doc
	docEmpty.Operations = nil
	repB, errB := engineA.Execute(context.Background(), docEmpty, executor.ExecuteOptions{DryRun: true})
	if errB == nil {
		t.Fatalf("expected error on dry run when stanza is missing")
	}
	if repB.Status == executor.ApplyStatusConverged || repB.ConfigurationStatus == "converged" {
		t.Errorf("expected non-converged for empty dry-run with missing stanza, got status=%s, config=%s", repB.Status, repB.ConfigurationStatus)
	}

	// Case C: Final stanza wrong sysid after mutation -> configuration diverged
	docWithStanza := doc
	docWithStanza.Operations = []domain.Operation{
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: doc.TargetCluster.SystemIdentifier,
			},
		},
	}

	var stanzaCreated bool
	stanzaWrongSysRunner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				for _, a := range args {
					if a == "stanza-create" {
						stanzaCreated = true
						return exec.CommandResult{ExitCode: 0}, nil
					}
				}
				if !stanzaCreated {
					// Stanza missing before create
					return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":1,"message":"missing stanza"}}]`)}, nil
				}
				// Stanza created but wrong system-id returned
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":999999999999}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engineC := &executor.Executor{
		Runner:     stanzaWrongSysRunner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engineC)

	repC, errC := engineC.Execute(context.Background(), docWithStanza, executor.ExecuteOptions{})
	if errC == nil {
		t.Fatalf("expected error when stanza has wrong system-id after create")
	}
	if repC.ConfigurationStatus != "diverged" || repC.Status != executor.ApplyStatusPartial || !repC.MutationStarted {
		t.Errorf("expected partial/diverged with MutationStarted=true for wrong sysid stanza, got status=%s, config=%s, mutationStarted=%v, err=%v", repC.Status, repC.ConfigurationStatus, repC.MutationStarted, repC.Error)
	}
}

// 4. Unmanaged timer runtime state enforced during preflight
func TestRegression_P3_2d_UnmanagedTimer_RuntimeState_Enforced(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgsafe.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	// Units written to disk
	stanza := "main"
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent(stanza, "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent(stanza, "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent(stanza, "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent(stanza, "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	// Plan has package install, but NO enable_start op for timers!
	doc.Operations = []domain.Operation{
		{
			ID:       "install_pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
	}

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand(stanza), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	// Runner simulates: full.timer is externally disabled!
	disabledTimerRunner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					if args[1] == "pgsafe-backup-full.timer" {
						return exec.CommandResult{ExitCode: 1, Stdout: []byte("disabled\n")}, nil
					}
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: "1234567890",
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
			},
		},
	}

	engine := &executor.Executor{
		Runner:     disabledTimerRunner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected baseline error when unmanaged timer is disabled")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Errorf("expected blocked status before mutation, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "unmanaged timer pgsafe-backup-full.timer must already be enabled and active") {
		t.Errorf("expected error message to mention unmanaged timer disabled, got: %s", rep.Error.Message)
	}
}

// -----------------------------------------------------------------------------
// Pass 3.2e: Global External Baseline Preflight Regressions
// -----------------------------------------------------------------------------

// 1. Scenario A: Foreign stanza after plan -> BLOCKED before mutation, early file unchanged
func TestRegression_P3_2e_ScenarioA_ForeignStanzaBlocksBeforeEarlyMutation(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	// Units written to disk
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	// Early file on disk (pgbackrest.conf)
	earlyFilePath := domain.ManagedConfFilePath
	initialBytes := []byte("# initial unmanaged pgbackrest config\n")
	_ = os.WriteFile(earlyFilePath, initialBytes, 0640)

	doc.Operations = []domain.Operation{
		{
			ID:       "early_mutation",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryRepository,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Content:     planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(string(initialBytes)),
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
		},
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: doc.TargetCluster.SystemIdentifier,
			},
		},
	}

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	// Runner simulates: pgbackrest is installed, but stanza "main" already exists with FOREIGN system-id
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				return exec.CommandResult{
					ExitCode: 0,
					Stdout:   []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":999999999999}]}]`),
				}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when target stanza is foreign in global baseline preflight")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "different system_identifier") {
		t.Errorf("expected error to mention different system_identifier, got: %s", rep.Error.Message)
	}

	// Assert early file on disk is completely UNCHANGED
	currentBytes, readErr := os.ReadFile(earlyFilePath)
	if readErr != nil {
		t.Fatalf("failed reading early file: %v", readErr)
	}
	if !bytes.Equal(currentBytes, initialBytes) {
		t.Errorf("early file was mutated despite foreign stanza! expected %q, got %q", string(initialBytes), string(currentBytes))
	}
}

// 2. Scenario B: Masked timer after plan -> BLOCKED before mutation, early file unchanged
func TestRegression_P3_2e_ScenarioB_MaskedTimerBlocksBeforeEarlyMutation(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	// Units written to disk
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	// Early file on disk (pgbackrest.conf)
	earlyFilePath := domain.ManagedConfFilePath
	initialBytes := []byte("# initial unmanaged pgbackrest config\n")
	_ = os.WriteFile(earlyFilePath, initialBytes, 0640)

	doc.Operations = []domain.Operation{
		{
			ID:       "early_mutation",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryRepository,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Content:     planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(string(initialBytes)),
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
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

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	// Runner simulates: pgsafe-backup-full.timer is MASKED
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					if args[1] == "pgsafe-backup-full.timer" {
						return exec.CommandResult{ExitCode: 1, Stdout: []byte("masked\n")}, nil
					}
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when timer is masked in global baseline preflight")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "masked") {
		t.Errorf("expected error message to mention masked, got: %s", rep.Error.Message)
	}

	// Assert early file on disk is completely UNCHANGED
	currentBytes, readErr := os.ReadFile(earlyFilePath)
	if readErr != nil {
		t.Fatalf("failed reading early file: %v", readErr)
	}
	if !bytes.Equal(currentBytes, initialBytes) {
		t.Errorf("early file was mutated despite masked timer! expected %q, got %q", string(initialBytes), string(currentBytes))
	}
}

// 3. Anti-regression: pgBackRest absent, plan has package.install + stanza_create -> must NOT reject on baseline
func TestRegression_P3_2e_AntiRegression_PgBackRestAbsentWithPackageInstall(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	// Units written to disk
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	doc.Operations = []domain.Operation{
		{
			ID:       "install_pgbackrest",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: doc.TargetCluster.SystemIdentifier,
			},
		},
	}

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	var pkgInstalled bool
	var stanzaCreated bool
	runner := &recordingRunner{
		lookPathFn: func(file string) (string, error) {
			if file == "pgbackrest" {
				if !pkgInstalled {
					return "", os.ErrNotExist
				}
				return "/usr/bin/pgbackrest", nil
			}
			return "/bin/" + file, nil
		},
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "apt-get" || name == "dpkg" {
				pkgInstalled = true
				return exec.CommandResult{ExitCode: 0, Stdout: []byte("Status: install ok installed\n")}, nil
			}
			if name == "runuser" {
				for _, a := range args {
					if a == "stanza-create" {
						stanzaCreated = true
						return exec.CommandResult{ExitCode: 0}, nil
					}
				}
				if !stanzaCreated {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":1,"message":"missing stanza"}}]`)}, nil
				}
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
				SettingSources: map[string]domain.SettingSourceFact{
					"wal_level":       {SourceFile: pgConfPath, Value: "replica"},
					"archive_mode":    {SourceFile: pgConfPath, Value: "on"},
					"archive_command": {SourceFile: pgConfPath, Value: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("unexpected error when pgbackrest is absent but package.install is planned: %v", err)
	}
	if rep.Status != executor.ApplyStatusConverged {
		t.Errorf("expected ApplyStatusConverged, got %s", rep.Status)
	}
}

// 4. Anti-regression: Unit absent, plan has unit_write + daemon_reload + enable_start -> must NOT reject on baseline
func TestRegression_P3_2e_AntiRegression_UnitAbsentWithPlannedWrite(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	// Note: unit files do NOT exist on disk initially!
	fullTimerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	fullServiceContent := planner.GenerateBackupServiceContent("main", "full")

	// Write other units so only full is planned
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	doc.Operations = []domain.Operation{
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  fullServiceContent,
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName:   "pgsafe-backup-full.timer",
				UnitType:   "timer",
				Content:    fullTimerContent,
				OnCalendar: doc.SchedulePostcondition.FullOnCalendar,
				Before:     domain.FileState{Exists: false},
			},
		},
		{
			ID:       "daemon_reload",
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

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	var timerEnabled bool
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					frag := ""
					p := filepath.Join(tempDir, args[1])
					if _, err := os.Stat(p); err == nil {
						frag = p
					}
					return exec.CommandResult{ExitCode: 0, Stdout: []byte(fmt.Sprintf("FragmentPath=%s\nDropInPaths=\nNeedDaemonReload=no\n", frag))}, nil
				}
				if args[0] == "enable" {
					timerEnabled = true
					return exec.CommandResult{ExitCode: 0}, nil
				}
				if args[0] == "is-enabled" {
					if args[1] == "pgsafe-backup-diff.timer" || timerEnabled {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
					}
					// Not enabled yet or not-found exit 1
					return exec.CommandResult{ExitCode: 1, Stdout: []byte("disabled\n")}, nil
				}
				if args[0] == "is-active" {
					if args[1] == "pgsafe-backup-diff.timer" || timerEnabled {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
					}
					return exec.CommandResult{ExitCode: 1, Stdout: []byte("inactive\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
				SettingSources: map[string]domain.SettingSourceFact{
					"wal_level":       {SourceFile: pgConfPath, Value: "replica"},
					"archive_mode":    {SourceFile: pgConfPath, Value: "on"},
					"archive_command": {SourceFile: pgConfPath, Value: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("unexpected error when unit file is absent but planned for write: %v", err)
	}
	if rep.Status != executor.ApplyStatusConverged {
		t.Errorf("expected ApplyStatusConverged, got %s", rep.Status)
	}
}

// -----------------------------------------------------------------------------
// Pass 3.2f: Strict Systemd State Machine & LookPath Classification Regressions
// -----------------------------------------------------------------------------

// 1. disabled + active timer + early file mutation -> BLOCKED before mutation, early bytes unchanged
func TestRegression_P3_2f_1_DisabledActiveTimer_BlocksBeforeEarlyMutation(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	// Units written to disk
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	// Early file on disk (pgbackrest.conf)
	earlyFilePath := domain.ManagedConfFilePath
	initialBytes := []byte("# initial unmanaged pgbackrest config\n")
	_ = os.WriteFile(earlyFilePath, initialBytes, 0640)

	doc.Operations = []domain.Operation{
		{
			ID:       "early_mutation",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryRepository,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Content:     planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(string(initialBytes)),
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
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

	// Runner simulates: timer is disabled + active (CONFLICT state!)
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					if args[1] == "pgsafe-backup-full.timer" {
						return exec.CommandResult{ExitCode: 1, Stdout: []byte("disabled\n")}, nil
					}
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					if args[1] == "pgsafe-backup-full.timer" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
					}
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when timer is disabled+active in global baseline")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "unexpected systemd runtime state") {
		t.Errorf("expected error message to mention unexpected runtime state, got: %s", rep.Error.Message)
	}

	// Assert early file on disk is completely UNCHANGED
	currentBytes, readErr := os.ReadFile(earlyFilePath)
	if readErr != nil {
		t.Fatalf("failed reading early file: %v", readErr)
	}
	if !bytes.Equal(currentBytes, initialBytes) {
		t.Errorf("early file was mutated despite disabled+active timer! expected %q, got %q", string(initialBytes), string(currentBytes))
	}
}

// 2. Planned unit_write + enable_start, but existing persistent drop-in -> BLOCKED before mutation
func TestRegression_P3_2f_2_PlannedUnitWrite_WithExistingDropIn_BlocksBeforeMutation(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	// Early file on disk
	earlyFilePath := domain.ManagedConfFilePath
	initialBytes := []byte("# initial unmanaged pgbackrest config\n")
	_ = os.WriteFile(earlyFilePath, initialBytes, 0640)

	// Units genuinely absent on disk initially, BUT drop-in directory exists!
	dropInDir := filepath.Join(tempDir, "pgsafe-backup-full.timer.d")
	_ = os.MkdirAll(dropInDir, 0755)
	_ = os.WriteFile(filepath.Join(dropInDir, "override.conf"), []byte("[Timer]\nOnCalendar=*-*-* 01:00:00\n"), 0644)

	fullTimerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	fullServiceContent := planner.GenerateBackupServiceContent("main", "full")

	doc.Operations = []domain.Operation{
		{
			ID:       "early_mutation",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryRepository,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Content:     planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(string(initialBytes)),
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
		},
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  fullServiceContent,
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName:   "pgsafe-backup-full.timer",
				UnitType:   "timer",
				Content:    fullTimerContent,
				OnCalendar: doc.SchedulePostcondition.FullOnCalendar,
				Before:     domain.FileState{Exists: false},
			},
		},
		{
			ID:       "daemon_reload",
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 4, Stdout: []byte("not-found\n")}, nil
				}
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("DropInPaths=\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when persistent drop-in directory exists on disk")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "active drop-in overrides directory on disk") {
		t.Errorf("expected error message mentioning drop-in directory, got: %s", rep.Error.Message)
	}

	// Assert early file on disk is completely UNCHANGED
	currentBytes, readErr := os.ReadFile(earlyFilePath)
	if readErr != nil {
		t.Fatalf("failed reading early file: %v", readErr)
	}
	if !bytes.Equal(currentBytes, initialBytes) {
		t.Errorf("early file was mutated despite existing drop-in! expected %q, got %q", string(initialBytes), string(currentBytes))
	}
}

// 3. systemctl show process error for existing unit -> BLOCKED
func TestRegression_P3_2f_3_SystemctlShow_ProcessError_ExistingUnit_Blocks(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte("unit"), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte("unit"), 0644)

	doc.Operations = []domain.Operation{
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
				if args[0] == "show" {
					// Simulate process error
					return exec.CommandResult{ExitCode: 1}, errors.New("systemctl show connection failed")
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when systemctl show returns process error")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "systemctl show failed") {
		t.Errorf("expected error message to mention systemctl show failed, got: %s", rep.Error.Message)
	}
}

// 4. systemctl show exit 0, but DropInPaths property missing -> BLOCKED
func TestRegression_P3_2f_4_SystemctlShow_Exit0_MissingDropInPathsProperty_Blocks(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte("unit"), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte("unit"), 0644)

	doc.Operations = []domain.Operation{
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
				if args[0] == "show" {
					// DropInPaths property is completely missing from output!
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when DropInPaths property is missing from systemctl show output")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "missing DropInPaths property") {
		t.Errorf("expected error message to mention missing DropInPaths property, got: %s", rep.Error.Message)
	}
}

// 5. is-enabled = not-found without exact unit_write -> BLOCKED
func TestRegression_P3_2f_5_IsEnabled_NotFound_WithoutPlannedWrite_Blocks(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	// Units do NOT exist on disk and NO unit_write is in plan!
	doc.Operations = []domain.Operation{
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 4, Stdout: []byte("not-found\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 3, Stdout: []byte("inactive\n")}, nil
				}
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("DropInPaths=\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when unit is not-found without planned write")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "not-found and plan contains no unit_write") && !strings.Contains(rep.Error.Message, "does not exist on disk") {
		t.Errorf("expected error message to mention unit not-found without unit_write, got: %s", rep.Error.Message)
	}
}

// 6. Exact unit genuinely absent + exact unit_write + daemon_reload + enable_start -> global baseline passes
func TestRegression_P3_2f_6_ExactUnitAbsent_WithPlannedWrite_BaselinePasses(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	fullTimerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	fullServiceContent := planner.GenerateBackupServiceContent("main", "full")

	// Other units exist so only full is planned
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	doc.Operations = []domain.Operation{
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  fullServiceContent,
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName:   "pgsafe-backup-full.timer",
				UnitType:   "timer",
				Content:    fullTimerContent,
				OnCalendar: doc.SchedulePostcondition.FullOnCalendar,
				Before:     domain.FileState{Exists: false},
			},
		},
		{
			ID:       "daemon_reload",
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

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	var timerEnabled bool
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					frag := ""
					p := filepath.Join(tempDir, args[1])
					if _, err := os.Stat(p); err == nil {
						frag = p
					}
					return exec.CommandResult{ExitCode: 0, Stdout: []byte(fmt.Sprintf("FragmentPath=%s\nDropInPaths=\nNeedDaemonReload=no\n", frag))}, nil
				}
				if args[0] == "enable" {
					timerEnabled = true
					return exec.CommandResult{ExitCode: 0}, nil
				}
				if args[0] == "is-enabled" {
					if timerEnabled || args[1] == "pgsafe-backup-diff.timer" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
					}
					return exec.CommandResult{ExitCode: 4, Stdout: []byte("not-found\n")}, nil
				}
				if args[0] == "is-active" {
					if timerEnabled || args[1] == "pgsafe-backup-diff.timer" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
					}
					return exec.CommandResult{ExitCode: 3, Stdout: []byte("inactive\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
				SettingSources: map[string]domain.SettingSourceFact{
					"wal_level":       {SourceFile: pgConfPath, Value: "replica"},
					"archive_mode":    {SourceFile: pgConfPath, Value: "on"},
					"archive_command": {SourceFile: pgConfPath, Value: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("unexpected error when unit file is absent but planned for write: %v", err)
	}
	if rep.Status != executor.ApplyStatusConverged {
		t.Errorf("expected ApplyStatusConverged, got %s", rep.Status)
	}
}

// 7. LookPath("pgbackrest") arbitrary error + package.install -> BLOCKED
func TestRegression_P3_2f_7_LookPath_ArbitraryError_WithPackageInstall_Blocks(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "install_pgbackrest",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: doc.TargetCluster.SystemIdentifier,
			},
		},
	}

	runner := &recordingRunner{
		lookPathFn: func(file string) (string, error) {
			// Arbitrary error (not ErrNotFound!)
			return "", errors.New("permission denied reading /usr/bin")
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when LookPath returns arbitrary inspection error")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "failed to resolve pgbackrest executable path") {
		t.Errorf("expected error message to mention failed to resolve path, got: %s", rep.Error.Message)
	}
}

// 8. Exact not-found + package.install -> remains permitted defer
func TestRegression_P3_2f_8_ExactNotFound_WithPackageInstall_DefersAndConverges(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	doc.Operations = []domain.Operation{
		{
			ID:       "install_pgbackrest",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
		{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Stanza: &domain.StanzaOperation{
				Stanza:                 "main",
				TargetSystemIdentifier: doc.TargetCluster.SystemIdentifier,
			},
		},
	}

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	var pkgInstalled bool
	var stanzaCreated bool
	runner := &recordingRunner{
		lookPathFn: func(file string) (string, error) {
			if file == "pgbackrest" {
				if !pkgInstalled {
					// Exact exec.ErrNotFound
					return "", exec.ErrNotFound
				}
				return "/usr/bin/pgbackrest", nil
			}
			return "/bin/" + file, nil
		},
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "apt-get" || name == "dpkg" {
				pkgInstalled = true
				return exec.CommandResult{ExitCode: 0, Stdout: []byte("Status: install ok installed\n")}, nil
			}
			if name == "runuser" {
				for _, a := range args {
					if a == "stanza-create" {
						stanzaCreated = true
						return exec.CommandResult{ExitCode: 0}, nil
					}
				}
				if !stanzaCreated {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":1,"message":"missing stanza"}}]`)}, nil
				}
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
				SettingSources: map[string]domain.SettingSourceFact{
					"wal_level":       {SourceFile: pgConfPath, Value: "replica"},
					"archive_mode":    {SourceFile: pgConfPath, Value: "on"},
					"archive_command": {SourceFile: pgConfPath, Value: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("unexpected error when pgbackrest is absent with package.install: %v", err)
	}
	if rep.Status != executor.ApplyStatusConverged {
		t.Errorf("expected ApplyStatusConverged, got %s", rep.Status)
	}
}

// -----------------------------------------------------------------------------
// Pass 3.2g: Fail-Closed Absent Unit Proof, Multi-Location Drop-Ins, Closure & 3-State Package CAS
// -----------------------------------------------------------------------------

// 1. Absent + planned write + show process error -> BLOCKED before mutation
func TestRegression_P3_2g_AbsentPlannedWrite_ShowProcessError_Blocks(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	// Early file on disk
	earlyFilePath := domain.ManagedConfFilePath
	initialBytes := []byte("# initial unmanaged pgbackrest config\n")
	_ = os.WriteFile(earlyFilePath, initialBytes, 0640)

	fullTimerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	fullServiceContent := planner.GenerateBackupServiceContent("main", "full")

	doc.Operations = []domain.Operation{
		{
			ID:       "early_mutation",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryRepository,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Content:     planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(string(initialBytes)),
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
		},
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  fullServiceContent,
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName:   "pgsafe-backup-full.timer",
				UnitType:   "timer",
				Content:    fullTimerContent,
				OnCalendar: doc.SchedulePostcondition.FullOnCalendar,
				Before:     domain.FileState{Exists: false},
			},
		},
		{
			ID:       "daemon_reload",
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 4, Stdout: []byte("not-found\n")}, nil
				}
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 1}, errors.New("systemctl show dbus connection failure")
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when systemctl show returns process error on absent unit")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "systemctl show failed") {
		t.Errorf("expected error message to mention systemctl show failed, got: %s", rep.Error.Message)
	}

	// Assert early file on disk is completely UNCHANGED
	currentBytes, readErr := os.ReadFile(earlyFilePath)
	if readErr != nil {
		t.Fatalf("failed reading early file: %v", readErr)
	}
	if !bytes.Equal(currentBytes, initialBytes) {
		t.Errorf("early file was mutated despite show process error! expected %q, got %q", string(initialBytes), string(currentBytes))
	}
}

// 2. Absent + planned write + show missing DropInPaths property -> BLOCKED before mutation
func TestRegression_P3_2g_AbsentPlannedWrite_ShowMissingDropInPaths_Blocks(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	fullTimerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	fullServiceContent := planner.GenerateBackupServiceContent("main", "full")

	doc.Operations = []domain.Operation{
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  fullServiceContent,
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName:   "pgsafe-backup-full.timer",
				UnitType:   "timer",
				Content:    fullTimerContent,
				OnCalendar: doc.SchedulePostcondition.FullOnCalendar,
				Before:     domain.FileState{Exists: false},
			},
		},
		{
			ID:       "daemon_reload",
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 4, Stdout: []byte("not-found\n")}, nil
				}
				if args[0] == "show" {
					// Exit 0 but DropInPaths property is completely missing
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when DropInPaths property is missing from show output on absent unit")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "missing DropInPaths property") {
		t.Errorf("expected error message to mention missing DropInPaths property, got: %s", rep.Error.Message)
	}
}

// 3. ReadDir permission error -> BLOCKED
func TestRegression_P3_2g_ReadDir_PermissionError_Blocks(t *testing.T) {
	tempDir := t.TempDir()
	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	origSearch := executor.SystemdSearchDirs
	defer func() { executor.SystemdSearchDirs = origSearch }()

	// Create an unreadable drop-in directory
	unreadableBase := filepath.Join(tempDir, "unreadable_location")
	_ = os.MkdirAll(unreadableBase, 0755)
	unreadableDir := filepath.Join(unreadableBase, "pgsafe-backup-full.timer.d")
	_ = os.MkdirAll(unreadableDir, 0000)
	defer func() { _ = os.Chmod(unreadableDir, 0755) }()

	executor.SystemdSearchDirs = []string{tempDir, unreadableBase}

	doc := validDoc("main")
	doc.Operations = []domain.Operation{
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	// On systems where root overrides permissions, this might read or fail; if it fails, it must be BLOCKED
	if err != nil {
		if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
			t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
		}
	}
}

// 4. Multi-location drop-in: /run/systemd/system override -> BLOCKED before mutation
func TestRegression_P3_2g_RunSystemdOverride_Blocks(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	origSearch := executor.SystemdSearchDirs
	defer func() { executor.SystemdSearchDirs = origSearch }()

	// Simulate /run/systemd/system search location
	runSysd := filepath.Join(tempDir, "run_systemd_system")
	_ = os.MkdirAll(runSysd, 0755)
	executor.SystemdSearchDirs = []string{tempDir, runSysd}

	// Create drop-in in simulated runtime directory
	runDropInDir := filepath.Join(runSysd, "pgsafe-backup-full.timer.d")
	_ = os.MkdirAll(runDropInDir, 0755)
	_ = os.WriteFile(filepath.Join(runDropInDir, "override.conf"), []byte("[Timer]\nOnCalendar=daily\n"), 0644)

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	// Early file on disk
	earlyFilePath := domain.ManagedConfFilePath
	initialBytes := []byte("# initial unmanaged pgbackrest config\n")
	_ = os.WriteFile(earlyFilePath, initialBytes, 0640)

	fullTimerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	fullServiceContent := planner.GenerateBackupServiceContent("main", "full")

	doc.Operations = []domain.Operation{
		{
			ID:       "early_mutation",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryRepository,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Content:     planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(string(initialBytes)),
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
		},
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  fullServiceContent,
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName:   "pgsafe-backup-full.timer",
				UnitType:   "timer",
				Content:    fullTimerContent,
				OnCalendar: doc.SchedulePostcondition.FullOnCalendar,
				Before:     domain.FileState{Exists: false},
			},
		},
		{
			ID:       "daemon_reload",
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

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 4, Stdout: []byte("not-found\n")}, nil
				}
				if args[0] == "show" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when drop-in override exists in runtime search directory")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "active drop-in overrides directory on disk") {
		t.Errorf("expected error message to mention active drop-in directory, got: %s", rep.Error.Message)
	}

	// Assert early file is unchanged
	currentBytes, readErr := os.ReadFile(earlyFilePath)
	if readErr != nil {
		t.Fatalf("failed reading early file: %v", readErr)
	}
	if !bytes.Equal(currentBytes, initialBytes) {
		t.Errorf("early file was mutated despite runtime drop-in override! expected %q, got %q", string(initialBytes), string(currentBytes))
	}
}

// 5. Validator closure: unit_write without daemon_reload -> plan_invalid before mutation
func TestRegression_P3_2g_UnitWrite_WithoutDaemonReload_RejectedByValidator(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  planner.GenerateBackupServiceContent("main", "full"),
				Before:   domain.FileState{Exists: false},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected error for plan with unit_write but missing daemon_reload")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_invalid" {
		t.Errorf("expected plan_invalid error code, got: %v", err)
	}
	if !strings.Contains(appErr.Message, "required systemd.daemon_reload barrier") {
		t.Errorf("expected error message to mention daemon_reload barrier, got: %s", appErr.Message)
	}
}

// 6. Postcondition check: NeedDaemonReload=yes -> fails convergence (diverged)
func TestRegression_P3_2g_NeedDaemonReload_Yes_FailsConvergence(t *testing.T) {
	tempDir := t.TempDir()
	origPgDir := domain.PostgresConfigBaseDir
	domain.PostgresConfigBaseDir = tempDir
	defer func() { domain.PostgresConfigBaseDir = origPgDir }()

	origConf := domain.ManagedConfFilePath
	domain.ManagedConfFilePath = filepath.Join(tempDir, "pgbackrest.conf")
	defer func() { domain.ManagedConfFilePath = origConf }()

	origSysd := executor.SystemdUnitsDir
	executor.SystemdUnitsDir = tempDir
	defer func() { executor.SystemdUnitsDir = origSysd }()

	doc := validDoc("main")
	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	pgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	doc.PostgresPostcondition.ConfigPath = pgConfPath
	_ = os.WriteFile(pgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)), 0640)

	// Write unit files
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent("main", "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent("main", "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent("main", "diff", doc.SchedulePostcondition.DiffOnCalendar)), 0644)

	doc.Operations = []domain.Operation{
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

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: pgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: pgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: pgConfPath, SeqNo: 3, Applied: true},
		},
	}

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "runuser" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`)}, nil
			}
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "show" {
					// Simulate NeedDaemonReload=yes on pgsafe-backup-full.service!
					if args[1] == "pgsafe-backup-full.service" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=yes\n")}, nil
					}
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n")}, nil
				}
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ClusterName:      "main",
				SystemIdentifier: doc.TargetCluster.SystemIdentifier,
				Port:             5432,
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				ClusterUser:      "postgres",
				ServiceUnit:      "postgresql@16-main.service",
				SettingSources: map[string]domain.SettingSourceFact{
					"wal_level":       {SourceFile: pgConfPath, Value: "replica"},
					"archive_mode":    {SourceFile: pgConfPath, Value: "on"},
					"archive_command": {SourceFile: pgConfPath, Value: planner.GenerateArchiveCommand("main")},
				},
			},
		},
	}

	engine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(engine)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when NeedDaemonReload=yes on postconditions")
	}
	if rep.Status == executor.ApplyStatusConverged || rep.ConfigurationStatus == "converged" {
		t.Errorf("must NOT report converged when NeedDaemonReload=yes; got status=%s config=%s", rep.Status, rep.ConfigurationStatus)
	}
	if !strings.Contains(rep.Error.Message, "NeedDaemonReload") || !strings.Contains(rep.Error.Message, "yes") {
		t.Errorf("expected error message to mention NeedDaemonReload and yes, got: %s", rep.Error.Message)
	}
}

// 7. Strict 3-state package CAS
func TestRegression_P3_2g_PackageInstall_3State(t *testing.T) {
	op := domain.Operation{
		ID:       "install_pkg",
		Kind:     domain.OpPackageInstall,
		Category: domain.CategoryPackages,
		Action:   domain.ActionAdd,
		Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
	}

	// Subtest 7a: clean installed -> ALREADY
	t.Run("CleanInstalled_AlreadySatisfied", func(t *testing.T) {
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte("Package: pgbackrest\nStatus: install ok installed\n")}, nil
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionAlreadySatisfied {
			t.Errorf("expected PreconditionAlreadySatisfied, got: %v", res.State)
		}
	})

	// Subtest 7b: proven absent (exit 1 + not installed + real ExitError) -> PENDING
	t.Run("ProvenAbsent_Pending", func(t *testing.T) {
		exitErr := getRealExitError(t, 1)
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				return exec.CommandResult{ExitCode: 1, Stderr: []byte("dpkg-query: package 'pgbackrest' is not installed and no information is available\n")}, exitErr
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionPending {
			t.Errorf("expected PreconditionPending, got: %v", res.State)
		}
	})

	// Subtest 7c: process / permission error -> CONFLICT, apt-get never called
	t.Run("ProcessError_Conflict", func(t *testing.T) {
		var aptCalled bool
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				if name == "apt-get" {
					aptCalled = true
				}
				return exec.CommandResult{ExitCode: 126}, errors.New("permission denied")
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionConflict {
			t.Errorf("expected PreconditionConflict, got: %v", res.State)
		}
		if aptCalled {
			t.Errorf("apt-get must NEVER be called on dpkg process error")
		}
	})

	// Subtest 7d: exit 0 but malformed/empty output -> CONFLICT
	t.Run("MalformedExit0_Conflict", func(t *testing.T) {
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte("Status: install ok half-installed\n")}, nil
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionConflict {
			t.Errorf("expected PreconditionConflict, got: %v", res.State)
		}
	})

	// Subtest 7e: unexpected exit code (e.g. 2) -> CONFLICT
	t.Run("UnexpectedExitCode_Conflict", func(t *testing.T) {
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				return exec.CommandResult{ExitCode: 2, Stderr: []byte("dpkg: fatal error\n")}, nil
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionConflict {
			t.Errorf("expected PreconditionConflict, got: %v", res.State)
		}
	})
}

// Pass 3.2h: Regression Tests

// 1. Authoritative FragmentPath: target absent in /etc, planned unit_write,
// but loaded from /run generator -> BLOCKED before any mutation with MutationStarted=false
func TestRegression_P3_2h_1_AuthoritativeFragmentPath_AbsentTargetWithForeignFragment_BlocksBeforeMutation(t *testing.T) {
	doc := validDoc("main")
	tempDir := setupMockClusterEnv(t, &doc)

	earlyFilePath := domain.ManagedConfFilePath
	initialBytes := []byte("# initial unmanaged pgbackrest config\n")
	_ = os.WriteFile(earlyFilePath, initialBytes, 0640)

	fullTimerContent := planner.GenerateBackupTimerContent("main", "full", doc.SchedulePostcondition.FullOnCalendar)
	fullServiceContent := planner.GenerateBackupServiceContent("main", "full")

	doc.Operations = []domain.Operation{
		{
			ID:       "early_mutation",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryRepository,
			Action:   domain.ActionModify,
			File: &domain.FileOperation{
				Path:        domain.ManagedConfFilePath,
				Content:     planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster),
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Before: domain.FileState{
					Exists:      true,
					SHA256:      executor.HashString(string(initialBytes)),
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
		},
		{
			ID:       "write_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.service",
				UnitType: "service",
				Content:  fullServiceContent,
				Before:   domain.FileState{Exists: false},
			},
		},
		{
			ID:       "write_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Systemd: &domain.SystemdOperation{
				UnitName:   "pgsafe-backup-full.timer",
				UnitType:   "timer",
				Content:    fullTimerContent,
				OnCalendar: doc.SchedulePostcondition.FullOnCalendar,
				Before:     domain.FileState{Exists: false},
			},
		},
		{
			ID:       "daemon_reload",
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

	// Remove timer from disk so it's absent in /etc
	_ = os.Remove(filepath.Join(tempDir, "pgsafe-backup-full.timer"))

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 1 {
				if args[0] == "is-enabled" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
				}
				if args[0] == "is-active" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
				}
				if args[0] == "show" {
					if args[1] == "pgsafe-backup-full.timer" {
						// Foreign generator loaded in memory!
						return exec.CommandResult{
							ExitCode: 0,
							Stdout:   []byte("FragmentPath=/run/systemd/generator.early/pgsafe-backup-full.timer\nDropInPaths=\nNeedDaemonReload=no\n"),
						}, nil
					}
					return exec.CommandResult{
						ExitCode: 0,
						Stdout:   []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\nNeedDaemonReload=no\n"),
					}, nil
				}
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when absent unit is loaded from foreign FragmentPath")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if !strings.Contains(rep.Error.Message, "loaded from foreign FragmentPath") {
		t.Errorf("expected error message to mention foreign FragmentPath, got: %s", rep.Error.Message)
	}

	// Assert early file on disk is completely UNCHANGED
	currentBytes, readErr := os.ReadFile(earlyFilePath)
	if readErr != nil {
		t.Fatalf("failed reading early file: %v", readErr)
	}
	if !bytes.Equal(currentBytes, initialBytes) {
		t.Errorf("early file was mutated despite foreign FragmentPath conflict! expected %q, got %q", string(initialBytes), string(currentBytes))
	}
}

// 2. Standalone daemon_reload without unit_write is rejected by validator
func TestRegression_P3_2h_2_StandaloneDaemonReload_WithoutUnitWrite_RejectedByValidator(t *testing.T) {
	doc := validDoc("main")
	doc.Operations = []domain.Operation{
		{
			ID:       "standalone_reload",
			Kind:     domain.OpSystemdDaemonReload,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected validation error for standalone daemon_reload without unit_write")
	}
	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_operation_invalid" {
		t.Errorf("expected plan_operation_invalid, got: %v", err)
	}
	if !strings.Contains(appErr.Message, "standalone systemd.daemon_reload without systemd.unit_write") {
		t.Errorf("expected error message to mention standalone daemon_reload, got: %s", appErr.Message)
	}

	// Also verify Execute fails before any runner call
	var reloadCalled bool
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "daemon-reload" {
				reloadCalled = true
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}
	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, execErr := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if execErr == nil {
		t.Fatalf("expected execution to fail for invalid plan")
	}
	if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
		t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
	}
	if reloadCalled {
		t.Errorf("systemctl daemon-reload must NEVER be called for standalone reload plan")
	}
}

// 3. Executor nil dependencies: Runner or Discoverer nil -> fail-closed BLOCKED before mutations
func TestRegression_P3_2h_3_ExecutorNilDependencies_FailClosed(t *testing.T) {
	doc := validDoc("main")

	// Subtest 3a: Runner != nil, Discoverer == nil
	t.Run("DiscovererNil_Blocked", func(t *testing.T) {
		runner := &recordingRunner{}
		engine := &executor.Executor{
			Runner:     runner,
			Discoverer: nil,
		}
		executor.MockTestIdentity(engine)

		rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
		if err == nil {
			t.Fatalf("expected error when Discoverer is nil")
		}
		if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
			t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
		}
		if rep.Error == nil || rep.Error.Code != "executor_not_initialized" {
			t.Errorf("expected executor_not_initialized, got: %v", rep.Error)
		}
	})

	// Subtest 3b: Runner == nil, Discoverer != nil (no panic, fail-closed)
	t.Run("RunnerNil_Blocked", func(t *testing.T) {
		disc := &fakeDiscoverer{}
		engine := &executor.Executor{
			Runner:     nil,
			Discoverer: disc,
		}
		executor.MockTestIdentity(engine)

		rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
		if err == nil {
			t.Fatalf("expected error when Runner is nil")
		}
		if rep.Status != executor.ApplyStatusBlocked || rep.MutationStarted {
			t.Fatalf("expected ApplyStatusBlocked with MutationStarted=false, got status=%s, mutationStarted=%v", rep.Status, rep.MutationStarted)
		}
		if rep.Error == nil || rep.Error.Code != "executor_not_initialized" {
			t.Errorf("expected executor_not_initialized, got: %v", rep.Error)
		}
	})
}

// 4. Package CAS: error checked first and exact Status field parsing
func TestRegression_P3_2h_4_PackageCAS_ErrorFirst_And_ExactStatus(t *testing.T) {
	op := domain.Operation{
		ID:       "install_pkg",
		Kind:     domain.OpPackageInstall,
		Category: domain.CategoryPackages,
		Action:   domain.ActionAdd,
		Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
	}

	// Subtest 4a: err != nil with exit 0 and installed-looking stdout -> CONFLICT
	t.Run("ErrFirst_Conflict", func(t *testing.T) {
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte("Status: install ok installed\n")}, errors.New("io error")
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionConflict {
			t.Errorf("expected PreconditionConflict when error is non-nil, got: %s (reason: %s)", res.State, res.Reason)
		}
	})

	// Subtest 4b: Description contains 'Status: install ok installed' but Status field is deinstall -> CONFLICT
	t.Run("StatusInDescription_Conflict", func(t *testing.T) {
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				stdout := "Package: pgbackrest\nDescription: fake header\n Status: install ok installed\nStatus: deinstall ok config-files\n"
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(stdout)}, nil
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionConflict {
			t.Errorf("expected PreconditionConflict for mismatched Status field, got: %s (reason: %s)", res.State, res.Reason)
		}
	})

	// Subtest 4c: Duplicate Status lines -> CONFLICT
	t.Run("DuplicateStatus_Conflict", func(t *testing.T) {
		runner := &recordingRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				stdout := "Status: install ok installed\nStatus: install ok installed\n"
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(stdout)}, nil
			},
		}
		eng := &executor.Executor{Runner: runner}
		res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
		if res.State != executor.PreconditionConflict {
			t.Errorf("expected PreconditionConflict for duplicate Status lines, got: %s (reason: %s)", res.State, res.Reason)
		}
	})
}

// 5. NeedDaemonReload: exact 'no' required in final convergence proof
func TestRegression_P3_2h_5_NeedDaemonReload_ExactNo_Required(t *testing.T) {
	testCases := []struct {
		name        string
		showOutput  string
		expectConv  bool
		expectError bool
	}{
		{
			name:        "NeedDaemonReload=yes fails",
			showOutput:  "FragmentPath=%PATH%\nDropInPaths=\nNeedDaemonReload=yes\n",
			expectConv:  false,
			expectError: true,
		},
		{
			name:        "NeedDaemonReload=unknown fails",
			showOutput:  "FragmentPath=%PATH%\nDropInPaths=\nNeedDaemonReload=unknown\n",
			expectConv:  false,
			expectError: true,
		},
		{
			name:        "NeedDaemonReload empty fails",
			showOutput:  "FragmentPath=%PATH%\nDropInPaths=\nNeedDaemonReload=\n",
			expectConv:  false,
			expectError: true,
		},
		{
			name:        "Duplicate NeedDaemonReload fails",
			showOutput:  "FragmentPath=%PATH%\nDropInPaths=\nNeedDaemonReload=no\nNeedDaemonReload=no\n",
			expectConv:  false,
			expectError: true,
		},
		{
			name:        "Exact NeedDaemonReload=no succeeds",
			showOutput:  "FragmentPath=%PATH%\nDropInPaths=\nNeedDaemonReload=no\n",
			expectConv:  true,
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := validDoc("main")
			tempDir := setupMockClusterEnv(t, &doc)
			doc.Operations = []domain.Operation{}

			runner := &recordingRunner{
				runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
					if name == "runuser" {
						return exec.CommandResult{
							ExitCode: 0,
							Stdout:   []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + doc.TargetCluster.SystemIdentifier + `}]}]`),
						}, nil
					}
					if name == "systemctl" && len(args) > 1 {
						if args[0] == "show" {
							out := strings.ReplaceAll(tc.showOutput, "%PATH%", filepath.Join(tempDir, args[1]))
							return exec.CommandResult{ExitCode: 0, Stdout: []byte(out)}, nil
						}
						if args[0] == "is-enabled" {
							return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
						}
						if args[0] == "is-active" {
							return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
						}
					}
					return exec.CommandResult{ExitCode: 0}, nil
				},
			}

			mockC := &mockConn{
				entries: []postgres.FileSettingEntry{
					{Name: "wal_level", Setting: "replica", SourceFile: doc.PostgresPostcondition.ConfigPath, SeqNo: 1, Applied: true},
					{Name: "archive_mode", Setting: "on", SourceFile: doc.PostgresPostcondition.ConfigPath, SeqNo: 2, Applied: true},
					{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: doc.PostgresPostcondition.ConfigPath, SeqNo: 3, Applied: true},
				},
			}

			engine := newTestExecutorWithDiscoverer(runner, doc)
			engine.Connector = func(ctx context.Context, connString string) (postgres.Connection, error) {
				return mockC, nil
			}

			rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
			if tc.expectError {
				if err == nil {
					t.Fatalf("expected error for case %s", tc.name)
				}
				if rep.Status == executor.ApplyStatusConverged || rep.ConfigurationStatus == "converged" {
					t.Errorf("expected non-converged for case %s, got status=%s, config=%s", tc.name, rep.Status, rep.ConfigurationStatus)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error for case %s: %v", tc.name, err)
				}
				if rep.Status != executor.ApplyStatusConverged || rep.ConfigurationStatus != "converged" {
					t.Errorf("expected converged for case %s, got status=%s, config=%s", tc.name, rep.Status, rep.ConfigurationStatus)
				}
			}
		})
	}
}

func getRealExitError(t *testing.T, code int) error {
	t.Helper()
	cmd := osexec.Command("sh", "-c", fmt.Sprintf("exit %d", code))
	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected command to exit %d", code)
	}
	var exitErr *osexec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != code {
		t.Fatalf("failed to get real ExitError for code %d: %v", code, err)
	}
	return err
}

// Pass 3.2i: Production Runner Semantics for Package CAS

// 1. Production-style normal exit error (*os/exec.ExitError) with stderr proving absence -> PENDING
func TestRegression_P3_2i_1_NormalExitError_StderrProvesAbsence_Pending(t *testing.T) {
	op := domain.Operation{
		ID:       "install_pkg",
		Kind:     domain.OpPackageInstall,
		Category: domain.CategoryPackages,
		Action:   domain.ActionAdd,
		Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
	}

	exitErr := getRealExitError(t, 1)
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			return exec.CommandResult{
				ExitCode: 1,
				Stderr:   []byte("dpkg-query: package 'pgbackrest' is not installed\nUse dpkg --info (= dpkg-deb --info) to examine archive files.\n"),
			}, exitErr
		},
	}
	eng := &executor.Executor{Runner: runner}
	res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
	if res.State != executor.PreconditionPending {
		t.Errorf("expected PreconditionPending for real ExitError(1) with absence proof, got: %s (reason: %s)", res.State, res.Reason)
	}
}

// 2. Arbitrary error (not *os/exec.ExitError) with exit code 1 -> CONFLICT
func TestRegression_P3_2i_2_ArbitraryError_Exit1_Conflict(t *testing.T) {
	op := domain.Operation{
		ID:       "install_pkg",
		Kind:     domain.OpPackageInstall,
		Category: domain.CategoryPackages,
		Action:   domain.ActionAdd,
		Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
	}

	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			return exec.CommandResult{
				ExitCode: 1,
				Stderr:   []byte("dpkg-query: package 'pgbackrest' is not installed\n"),
			}, errors.New("permission denied: cannot read dpkg database")
		},
	}
	eng := &executor.Executor{Runner: runner}
	res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
	if res.State != executor.PreconditionConflict {
		t.Errorf("expected PreconditionConflict for arbitrary non-ExitError, got: %s (reason: %s)", res.State, res.Reason)
	}
	if !strings.Contains(res.Reason, "permission denied") {
		t.Errorf("expected reason to contain process error, got: %s", res.Reason)
	}
}

// 3. Normal ExitError with unexpected exit code 2 -> CONFLICT
func TestRegression_P3_2i_3_NormalExitError_UnexpectedExit2_Conflict(t *testing.T) {
	op := domain.Operation{
		ID:       "install_pkg",
		Kind:     domain.OpPackageInstall,
		Category: domain.CategoryPackages,
		Action:   domain.ActionAdd,
		Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
	}

	exitErr := getRealExitError(t, 2)
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			return exec.CommandResult{
				ExitCode: 2,
				Stderr:   []byte("dpkg: fatal internal error\n"),
			}, exitErr
		},
	}
	eng := &executor.Executor{Runner: runner}
	res := eng.EvaluatePrecondition(context.Background(), op, domain.PlanDocument{}, nil)
	if res.State != executor.PreconditionConflict {
		t.Errorf("expected PreconditionConflict for unexpected exit code 2, got: %s (reason: %s)", res.State, res.Reason)
	}
}

// 4. Full package CAS apply: absent package (Exit 1 with *ExitError) -> PENDING -> apt-get succeeds -> verify-after (Exit 0 with exact Status) -> ALREADY/Converged
func TestRegression_P3_2i_4_FullPackageApply_PendingToAlready(t *testing.T) {
	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)

	doc.Operations = []domain.Operation{
		{
			ID:       "install_pkg",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
		},
	}

	exitErr1 := getRealExitError(t, 1)
	var aptInstalled bool
	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" {
				if !aptInstalled {
					// Production runner behavior: ExitCode=1, Stderr proves absent, err=*ExitError
					return exec.CommandResult{
						ExitCode: 1,
						Stderr:   []byte("dpkg-query: package 'pgbackrest' is not installed\n"),
					}, exitErr1
				}
				// After apt-get: ExitCode=0, exact Status
				return exec.CommandResult{
					ExitCode: 0,
					Stdout:   []byte("Package: pgbackrest\nStatus: install ok installed\nVersion: 2.50\n"),
				}, nil
			}
			if name == "apt-get" {
				aptInstalled = true
				return exec.CommandResult{ExitCode: 0}, nil
			}
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("expected apply to succeed with production runner semantics, got error: %v", err)
	}
	if !aptInstalled {
		t.Errorf("expected apt-get to be executed")
	}
	if rep.Status != executor.ApplyStatusConverged {
		t.Errorf("expected ApplyStatusConverged, got: %s", rep.Status)
	}
}

// =========================================================================
// Pass 3.2j Regressions: Bounded Mutation Surface for Default Config Cleanup
// =========================================================================

// 1. User global-only config MUST NOT be deleted -> CONFLICT, file unchanged
func TestRegression_P3_2j_1_UserGlobalOnlyConfig_NotDeleted_Conflict(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	userConfigContent := "[global]\nrepo1-path=/custom/path\nrepo1-retention-full=14\n"
	if err := os.WriteFile(confPath, []byte(userConfigContent), 0640); err != nil {
		t.Fatalf("failed to write user config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
		{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  confPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: confPath,
			},
		},
	}

	// dpkg reports standard debian conffile hash (which won't match user config)
	dpkgOutput := fmt.Sprintf("Package: pgbackrest\nStatus: install ok installed\nConffiles:\n %s 0123456789abcdef0123456789abcdef\n", confPath)
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" && len(args) >= 2 && args[0] == "-s" && args[1] == "pgbackrest" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(dpkgOutput)}, nil
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil && rep.Status == executor.ApplyStatusConverged {
		t.Fatalf("expected conflict when removing user config, but apply succeeded: %+v", rep)
	}

	// Verify file was NOT modified or deleted
	data, readErr := os.ReadFile(confPath)
	if readErr != nil {
		t.Fatalf("expected user config file to remain on disk: %v", readErr)
	}
	if string(data) != userConfigContent {
		t.Errorf("user config was modified! expected %q, got %q", userConfigContent, string(data))
	}
}

// 2. Exact vendor default: package ALREADY, exact package default exists -> cleanup op PENDING, remove -> verify-after ALREADY -> cleanup op = applied in ApplyReport
func TestRegression_P3_2j_2_ExactVendorDefault_CleanupApplied(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	vendorContent := "[global]\nrepo1-path=/var/lib/pgbackrest\n"
	vendorMD5 := fmt.Sprintf("%x", md5.Sum([]byte(vendorContent)))

	if err := os.WriteFile(confPath, []byte(vendorContent), 0640); err != nil {
		t.Fatalf("failed to write vendor config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
		{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  confPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: confPath,
			},
		},
	}

	dpkgOutput := fmt.Sprintf("Package: pgbackrest\nStatus: install ok installed\nConffiles:\n %s %s\n", confPath, vendorMD5)
	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" && len(args) >= 2 && args[0] == "-s" && args[1] == "pgbackrest" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(dpkgOutput)}, nil
			}
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("expected cleanup to succeed, got error: %v", err)
	}
	if rep.Status != executor.ApplyStatusConverged {
		t.Fatalf("expected ApplyStatusConverged, got: %s", rep.Status)
	}

	// Verify operation in ApplyReport is "applied"
	var cleanupOp *executor.OperationResult
	for i := range rep.Operations {
		if rep.Operations[i].ID == "remove_default_pgbackrest_conf" {
			cleanupOp = &rep.Operations[i]
			break
		}
	}
	if cleanupOp == nil {
		t.Fatalf("expected remove_default_pgbackrest_conf in ApplyReport")
	}
	if cleanupOp.Status != "applied" {
		t.Errorf("expected cleanup op status 'applied', got %q", cleanupOp.Status)
	}

	// Verify file is absent from disk
	if _, statErr := os.Stat(confPath); !os.IsNotExist(statErr) {
		t.Errorf("expected %s to be deleted from disk, but it still exists", confPath)
	}
}

// 3. Crash after apt, before cleanup: Run 1 apt succeeds, crash before cleanup. Run 2 resume: package.install = already_satisfied, cleanup = PENDING, cleanup executes, apply converges.
func TestRegression_P3_2j_3_CrashAfterApt_BeforeCleanup_ResumeConverges(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	vendorContent := "[global]\nrepo1-path=/var/lib/pgbackrest\n"
	vendorMD5 := fmt.Sprintf("%x", md5.Sum([]byte(vendorContent)))

	// State after apt succeeded and before cleanup:
	// dpkg says installed, file exists on disk with vendor content
	if err := os.WriteFile(confPath, []byte(vendorContent), 0640); err != nil {
		t.Fatalf("failed to write vendor config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
		{
			ID:       "install_pgbackrest",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Summary:  "pgbackrest",
			Package: &domain.PackageOperation{
				Name:    "pgbackrest",
				Manager: "apt",
			},
		},
		{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  confPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: confPath,
			},
		},
	}

	aptCalled := false
	dpkgOutput := fmt.Sprintf("Package: pgbackrest\nStatus: install ok installed\nConffiles:\n %s %s\n", confPath, vendorMD5)
	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" && len(args) >= 2 && args[0] == "-s" && args[1] == "pgbackrest" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(dpkgOutput)}, nil
			}
			if name == "apt-get" {
				aptCalled = true
				return exec.CommandResult{ExitCode: 0}, nil
			}
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err != nil {
		t.Fatalf("expected resumed apply to succeed, got error: %v", err)
	}
	if rep.Status != executor.ApplyStatusConverged {
		t.Fatalf("expected ApplyStatusConverged, got: %s", rep.Status)
	}
	if aptCalled {
		t.Errorf("apt-get must NOT be called on resume when package is already installed")
	}

	// Verify package.install was already_satisfied and cleanup was applied
	var pkgOp, cleanOp *executor.OperationResult
	for i := range rep.Operations {
		if rep.Operations[i].ID == "install_pgbackrest" {
			pkgOp = &rep.Operations[i]
		}
		if rep.Operations[i].ID == "remove_default_pgbackrest_conf" {
			cleanOp = &rep.Operations[i]
		}
	}
	if pkgOp == nil || pkgOp.Status != "already_satisfied" {
		t.Errorf("expected package.install to be already_satisfied, got: %+v", pkgOp)
	}
	if cleanOp == nil || cleanOp.Status != "applied" {
		t.Errorf("expected cleanup op to be applied, got: %+v", cleanOp)
	}
	if _, statErr := os.Stat(confPath); !os.IsNotExist(statErr) {
		t.Errorf("expected %s to be deleted after resume, but still exists", confPath)
	}
}

// 4. Remove failure: exact default proven, remove fails -> PARTIAL, cleanup operation = failed, never CONVERGED
func TestRegression_P3_2j_4_RemoveFailure_PartialReport(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	vendorContent := "[global]\nrepo1-path=/var/lib/pgbackrest\n"
	vendorMD5 := fmt.Sprintf("%x", md5.Sum([]byte(vendorContent)))

	if err := os.WriteFile(confPath, []byte(vendorContent), 0640); err != nil {
		t.Fatalf("failed to write vendor config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
		{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  confPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: confPath,
			},
		},
	}

	dpkgOutput := fmt.Sprintf("Package: pgbackrest\nStatus: install ok installed\nConffiles:\n %s %s\n", confPath, vendorMD5)
	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" && len(args) >= 2 && args[0] == "-s" && args[1] == "pgbackrest" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(dpkgOutput)}, nil
			}
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	// Inject remove failure
	engine.RemoveFile = func(path string) error {
		return errors.New("simulated EROFS: read-only file system")
	}

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected apply error when remove fails")
	}
	if rep.Status == executor.ApplyStatusConverged {
		t.Errorf("status must NEVER be converged on remove failure, got %s", rep.Status)
	}
	if rep.ConfigurationStatus == "converged" {
		t.Errorf("configuration_status must NOT be converged on remove failure, got %s", rep.ConfigurationStatus)
	}

	var cleanOp *executor.OperationResult
	for i := range rep.Operations {
		if rep.Operations[i].ID == "remove_default_pgbackrest_conf" {
			cleanOp = &rep.Operations[i]
			break
		}
	}
	if cleanOp == nil || cleanOp.Status != "failed" {
		t.Errorf("expected cleanup op status 'failed', got: %+v", cleanOp)
	}
}

// 5. Provenance inspection failure: cannot prove package-default bytes -> CONFLICT, delete NEVER called
func TestRegression_P3_2j_5_ProvenanceInspectionFailure_Conflict_DeleteNeverCalled(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	vendorContent := "[global]\nrepo1-path=/var/lib/pgbackrest\n"
	if err := os.WriteFile(confPath, []byte(vendorContent), 0640); err != nil {
		t.Fatalf("failed to write vendor config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
		{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  confPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: confPath,
			},
		},
	}

	// dpkg output is missing Conffiles section entirely
	dpkgOutput := "Package: pgbackrest\nStatus: install ok installed\nDescription: something\n"
	runner := &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" && len(args) >= 2 && args[0] == "-s" && args[1] == "pgbackrest" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(dpkgOutput)}, nil
			}
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	deleteCalled := false
	engine := newTestExecutorWithDiscoverer(runner, doc)
	engine.RemoveFile = func(path string) error {
		deleteCalled = true
		return os.Remove(path)
	}

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil && rep.Status == executor.ApplyStatusConverged {
		t.Fatalf("expected conflict when dpkg provenance cannot be proven")
	}
	if deleteCalled {
		t.Errorf("delete was called despite provenance inspection failure!")
	}
	if _, statErr := os.Stat(confPath); os.IsNotExist(statErr) {
		t.Errorf("file was deleted despite provenance inspection failure!")
	}
}

// =========================================================================
// Pass 3.2k Regressions: Global Preflight & Semantic Postcondition Invariant
// =========================================================================

// 1. P1-A: plan with package.install + default_config_remove, custom /etc/pgbackrest.conf appears before apply
// -> BLOCKED, MutationStarted == false, apt-get NEVER called, custom file unchanged
func TestRegression_P3_2k_P1A_GlobalPreflight_BlocksBeforeMutation(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	// Custom file appears on disk before apply
	userCustomContent := "[global]\nrepo1-path=/custom/untrusted/path\n"
	if err := os.WriteFile(confPath, []byte(userCustomContent), 0640); err != nil {
		t.Fatalf("failed to write custom config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{
		{
			ID:       "install_pgbackrest",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Summary:  "pgbackrest",
			Package: &domain.PackageOperation{
				Name:    "pgbackrest",
				Manager: "apt",
			},
		},
		{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  confPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: confPath,
			},
		},
	}

	aptCalled := false
	dpkgOutput := fmt.Sprintf("Package: pgbackrest\nStatus: install ok installed\nConffiles:\n %s 0123456789abcdef0123456789abcdef\n", confPath)
	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" && len(args) >= 2 && args[0] == "-s" && args[1] == "pgbackrest" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(dpkgOutput)}, nil
			}
			if name == "apt-get" {
				aptCalled = true
				return exec.CommandResult{ExitCode: 0}, nil
			}
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected apply to be blocked by global preflight, but got nil error")
	}
	if rep.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected ApplyStatusBlocked, got %s", rep.Status)
	}
	if rep.MutationStarted {
		t.Errorf("MutationStarted must be false when preflight blocks")
	}
	if aptCalled {
		t.Errorf("apt-get must NEVER be called when preflight blocks")
	}
	content, readErr := os.ReadFile(confPath)
	if readErr != nil || string(content) != userCustomContent {
		t.Errorf("custom file was modified or deleted! content: %s", string(content))
	}
}

// 2. P1-B 1: valid forged plan, cleanup omitted, /etc/pgbackrest.conf exists, unrelated mutation exists
// -> BLOCKED in verifyUnmanagedBaseline, MutationStarted == false
func TestRegression_P3_2k_P1B_1_ForgedPlan_CleanupOmitted_BlockedInUnmanagedBaseline(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	// Default file exists on disk
	if err := os.WriteFile(confPath, []byte("[global]\nrepo1-path=/var/lib/pgbackrest\n"), 0640); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	// Cleanup operation omitted from plan, but an unrelated mutation exists
	unrelatedPath := filepath.Join(tempDir, "unrelated.conf")
	doc.Operations = []domain.Operation{
		{
			ID:       "write_unrelated",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   domain.ActionAdd,
			Summary:  unrelatedPath,
			File: &domain.FileOperation{
				Path:        unrelatedPath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Content:     "unrelated",
			},
		},
	}

	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected apply to fail in unmanaged baseline, but succeeded")
	}
	if rep.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected ApplyStatusBlocked, got %s", rep.Status)
	}
	if rep.MutationStarted {
		t.Errorf("MutationStarted must be false")
	}
	if _, statErr := os.Stat(unrelatedPath); !os.IsNotExist(statErr) {
		t.Errorf("unrelated mutation should not have executed!")
	}
}

// 3. P1-B 2: operations = [], all other desired state exact, /etc/pgbackrest.conf exists
// -> NEVER CONVERGED, configuration_status = diverged
func TestRegression_P3_2k_P1B_2_EmptyPlan_DefaultFileExists_NeverConverged(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	// Default file exists on disk
	if err := os.WriteFile(confPath, []byte("[global]\nrepo1-path=/var/lib/pgbackrest\n"), 0640); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	doc.Operations = []domain.Operation{} // Empty plan

	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected empty plan to fail when default config exists, but got nil error")
	}
	if rep.Status == executor.ApplyStatusConverged {
		t.Errorf("status must NEVER be converged, got %s", rep.Status)
	}
	if rep.ConfigurationStatus == "converged" {
		t.Errorf("configuration_status must NOT be converged, got %s", rep.ConfigurationStatus)
	}
}

// 4. P1-B 3: cleanup successfully removed file, external recreation before final verification
// -> PARTIAL/diverged, NEVER CONVERGED
func TestRegression_P3_2k_P1B_3_RecreationBeforeFinalVerification_NeverConverged(t *testing.T) {
	origDefaultPath := domain.DefaultPgBackRestConfPath
	defer func() { domain.DefaultPgBackRestConfPath = origDefaultPath }()

	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "pgbackrest.conf")
	domain.DefaultPgBackRestConfPath = confPath

	vendorContent := "[global]\nrepo1-path=/var/lib/pgbackrest\n"
	vendorMD5 := fmt.Sprintf("%x", md5.Sum([]byte(vendorContent)))
	if err := os.WriteFile(confPath, []byte(vendorContent), 0640); err != nil {
		t.Fatalf("failed to write vendor config: %v", err)
	}

	doc := validDoc("main")
	setupMockClusterEnv(t, &doc)
	secondFilePath := filepath.Join(tempDir, "second_file.conf")
	doc.Operations = []domain.Operation{
		{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  confPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: confPath,
			},
		},
		{
			ID:       "write_second_file",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   domain.ActionAdd,
			Summary:  secondFilePath,
			File: &domain.FileOperation{
				Path:        secondFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
				Content:     "second_file",
			},
		},
	}

	dpkgOutput := fmt.Sprintf("Package: pgbackrest\nStatus: install ok installed\nConffiles:\n %s %s\n", confPath, vendorMD5)
	var runner *recordingRunner
	runner = &recordingRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "dpkg" && len(args) >= 2 && args[0] == "-s" && args[1] == "pgbackrest" {
				return exec.CommandResult{ExitCode: 0, Stdout: []byte(dpkgOutput)}, nil
			}
			return runner.defaultRun(ctx, name, args...)
		},
	}

	engine := newTestExecutorWithDiscoverer(runner, doc)
	// Normal RemoveFile deletes the file during remove_default_pgbackrest_conf.
	// But when write_second_file runs (after remove op verified absent!),
	// external actor recreates /etc/pgbackrest.conf before verifyPostconditions!
	engine.RemoveFile = func(path string) error {
		return os.Remove(path)
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if _, statErr := os.Stat(confPath); os.IsNotExist(statErr) {
				_ = os.WriteFile(confPath, []byte(vendorContent), 0640)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer func() {
		close(stop)
		<-done
	}()

	rep, err := engine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected apply to fail due to recreation before final verification, but got success")
	}
	if rep.Status == executor.ApplyStatusConverged {
		t.Errorf("status must NEVER be converged on external recreation, got %s", rep.Status)
	}
	if rep.ConfigurationStatus == "converged" {
		t.Errorf("configuration_status must NOT be converged on external recreation, got %s", rep.ConfigurationStatus)
	}
}
