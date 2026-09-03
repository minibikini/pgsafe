package executor_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/executor"
	"github.com/minibikini/pgsafe/internal/planner"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type fakeRunner struct {
	runFn      func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
	lookPathFn func(file string) (string, error)
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if f.lookPathFn != nil {
		return f.lookPathFn(file)
	}
	return "/usr/bin/" + file, nil
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	if f.runFn != nil {
		return f.runFn(ctx, name, args...)
	}
	return exec.CommandResult{ExitCode: 0}, nil
}

type fakeDiscoverer struct {
	facts domain.Facts
	err   error
}

func (f *fakeDiscoverer) Discover(ctx context.Context) (domain.Facts, error) {
	return f.facts, f.err
}

func (f *fakeDiscoverer) DiscoverPlanningState(ctx context.Context, managedConfPath string, repoCfg domain.RepositoryConfig) (domain.PlanningState, error) {
	return domain.PlanningState{Recovery: f.facts}, f.err
}

func defaultTestPostcondition() *domain.PostgresPostcondition {
	return &domain.PostgresPostcondition{
		ConfigPath: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
		Stanza:     "main",
		Settings: []domain.ExpectedSetting{
			{Name: "wal_level", Value: "replica"},
			{Name: "archive_mode", Value: "on"},
			{Name: "archive_command", Value: "pgbackrest --stanza=main archive-push %p"},
		},
	}
}

func defaultTestRepoPostcondition() *domain.RepositoryPostcondition {
	return &domain.RepositoryPostcondition{
		Stanza:        "main",
		Type:          domain.RepoTypePosix,
		PosixPath:     "/var/lib/pgbackrest",
		RetentionFull: 2,
		RetentionDiff: 7,
	}
}

func defaultTestSchedulePostcondition() *domain.SchedulePostcondition {
	return &domain.SchedulePostcondition{
		Stanza:         "main",
		FullOnCalendar: "Sun *-*-* 02:00:00",
		DiffOnCalendar: "Mon..Sat *-*-* 02:00:00",
	}
}

func TestValidator_ForgedPlan_RejectsDangerousPaths(t *testing.T) {
	doc := domain.PlanDocument{
		SchemaVersion: 2,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "1234567890",
			ClusterUser:      "postgres",
		},
		PostgresPostcondition:   defaultTestPostcondition(),
		RepositoryPostcondition: defaultTestRepoPostcondition(),
		SchedulePostcondition:   defaultTestSchedulePostcondition(),
		Operations: []domain.Operation{
			{
				ID:   "evil_write",
				Kind: domain.OpFileWrite,
				File: &domain.FileOperation{
					Path:        "/etc/sudoers",
					Content:     "ALL ALL=(ALL) NOPASSWD: ALL",
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected validation error on forged plan file path")
	}

	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation error, got: %v", err)
	}
}

func TestValidator_ForgedPlan_RejectsDangerousUnits(t *testing.T) {
	doc := domain.PlanDocument{
		SchemaVersion: 2,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "1234567890",
			ClusterUser:      "postgres",
		},
		PostgresPostcondition:   defaultTestPostcondition(),
		RepositoryPostcondition: defaultTestRepoPostcondition(),
		SchedulePostcondition:   defaultTestSchedulePostcondition(),
		Operations: []domain.Operation{
			{
				ID:   "evil_service",
				Kind: domain.OpSystemdUnitWrite,
				Systemd: &domain.SystemdOperation{
					UnitName: "evil-miner.service",
					Content:  "[Unit]\nDescription=Evil",
				},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected validation error on unauthorized systemd unit")
	}

	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation error, got: %v", err)
	}
}

func TestExecutor_TargetIdentityMismatch_BlocksApply(t *testing.T) {
	runner := &fakeRunner{}
	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "2222222222222222222",
			},
		},
	}

	execEngine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
	}

	doc := domain.PlanDocument{
		SchemaVersion: 2,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "1111111111111111111",
			DataDirectory:    "/var/lib/postgresql/16/main",
			SocketDirectory:  "/var/run/postgresql",
			Port:             5432,
			ClusterUser:      "postgres",
		},
		PostgresPostcondition:   defaultTestPostcondition(),
		RepositoryPostcondition: defaultTestRepoPostcondition(),
		SchedulePostcondition:   defaultTestSchedulePostcondition(),
		Operations: []domain.Operation{
			{
				ID:       "install_pkg",
				Kind:     domain.OpPackageInstall,
				Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
				Category: domain.CategoryPackages,
				Action:   domain.ActionAdd,
			},
		},
	}

	report, err := execEngine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when system_identifier does not match")
	}

	if report.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected report status blocked, got: %s", report.Status)
	}
	if report.MutationStarted {
		t.Errorf("expected MutationStarted=false")
	}
	if report.Error.Code != "target_cluster_mismatch" {
		t.Errorf("expected error code target_cluster_mismatch, got: %s", report.Error.Code)
	}
}

func TestExecutor_DryRun_NoMutations(t *testing.T) {
	var ranCommands []string
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			ranCommands = append(ranCommands, name)
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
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
			},
		},
	}

	execEngine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
	}

	doc := domain.PlanDocument{
		SchemaVersion: 2,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "1234567890",
			DataDirectory:    "/var/lib/postgresql/16/main",
			SocketDirectory:  "/var/run/postgresql",
			Port:             5432,
			ClusterUser:      "postgres",
		},
		PostgresPostcondition:   defaultTestPostcondition(),
		RepositoryPostcondition: defaultTestRepoPostcondition(),
		SchedulePostcondition:   defaultTestSchedulePostcondition(),
		Operations: []domain.Operation{
			{
				ID:       "install_pkg",
				Kind:     domain.OpPackageInstall,
				Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
				Category: domain.CategoryPackages,
				Action:   domain.ActionAdd,
			},
		},
	}

	report, err := execEngine.Execute(context.Background(), doc, executor.ExecuteOptions{DryRun: true})
	if err != nil {
		t.Fatalf("unexpected error on dry-run: %v", err)
	}

	if report.Status != executor.ApplyStatusDryRun {
		t.Errorf("expected status dry_run on valid dry-run with operations, got: %s", report.Status)
	}
	if report.ConfigurationStatus != "unapplied" {
		t.Errorf("expected configuration_status unapplied, got: %s", report.ConfigurationStatus)
	}
	if report.MutationStarted {
		t.Errorf("expected MutationStarted=false on dry-run")
	}

	// Verify no apt-get / mutating commands were executed
	for _, cmd := range ranCommands {
		if cmd == "apt-get" || cmd == "systemctl" {
			t.Errorf("unexpected mutating command executed during dry run: %s", cmd)
		}
	}
}

func TestExecutor_CalculatePlanID_Deterministic(t *testing.T) {
	doc1 := domain.PlanDocument{
		SchemaVersion: 1,
		GeneratedAt:   time.Date(2026, 8, 30, 5, 0, 0, 0, time.UTC),
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			SystemIdentifier: "1234567890",
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
		},
		Operations: []domain.Operation{
			{ID: "install_pgbackrest", Kind: domain.OpPackageInstall, Package: &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"}},
		},
	}

	doc2 := domain.PlanDocument{
		SchemaVersion: 1,
		GeneratedAt:   time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC), // different timestamp
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			SystemIdentifier: "1234567890",
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
		},
		Operations: []domain.Operation{
			{ID: "install_pgbackrest", Kind: domain.OpPackageInstall, Package: &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"}},
		},
	}

	id1 := executor.CalculatePlanID(doc1)
	id2 := executor.CalculatePlanID(doc2)

	if id1 == "" || id2 == "" {
		t.Fatalf("expected non-empty plan IDs")
	}
	if id1 != id2 {
		t.Errorf("expected deterministic plan ID across identical operations, got %s != %s", id1, id2)
	}
}

type mockRow struct {
	err error
}

func (r mockRow) Scan(dest ...any) error {
	return r.err
}

type mockConn struct {
	entries []postgres.FileSettingEntry
}

func (m *mockConn) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return mockRow{err: pgx.ErrNoRows}
}

func (m *mockConn) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return &mockFileSettingsRows{entries: m.entries}, nil
}

func (m *mockConn) Close(ctx context.Context) error {
	return nil
}

type mockFileSettingsRows struct {
	entries []postgres.FileSettingEntry
	idx     int
}

func (m *mockFileSettingsRows) Close()                                         {}
func (m *mockFileSettingsRows) Err() error                                    { return nil }
func (m *mockFileSettingsRows) CommandTag() pgconn.CommandTag                 { return pgconn.CommandTag{} }
func (m *mockFileSettingsRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (m *mockFileSettingsRows) Values() ([]any, error)                        { return nil, nil }
func (m *mockFileSettingsRows) RawValues() [][]byte                           { return nil }
func (m *mockFileSettingsRows) Conn() *pgx.Conn                               { return nil }

func (m *mockFileSettingsRows) Next() bool {
	if m.idx < len(m.entries) {
		m.idx++
		return true
	}
	return false
}

func (m *mockFileSettingsRows) Scan(dest ...any) error {
	e := m.entries[m.idx-1]
	if len(dest) >= 6 {
		if name, ok := dest[0].(*string); ok {
			*name = e.Name
		}
		if set, ok := dest[1].(*string); ok {
			*set = e.Setting
		}
		if sf, ok := dest[2].(*string); ok {
			*sf = e.SourceFile
		}
		if errStr, ok := dest[3].(*string); ok {
			*errStr = e.Error
		}
		if seqno, ok := dest[4].(*int); ok {
			*seqno = e.SeqNo
		}
		if applied, ok := dest[5].(*bool); ok {
			*applied = e.Applied
		}
	}
	return nil
}



func TestExecutor_PostApplyVerification_Shadowed_FailsWithPartialStatus(t *testing.T) {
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

	target := domain.ClusterIdentifier{
		MajorVersion:     16,
		ClusterName:      "main",
		ServiceUnit:      "postgresql@16-main.service",
		SystemIdentifier: "1234567890",
		DataDirectory:    "/var/lib/postgresql/16/main",
		SocketDirectory:  "/var/run/postgresql",
		Port:             5432,
		ClusterUser:      "postgres",
	}

	pgConfDir := filepath.Join(tempDir, "16", "main", "conf.d")
	_ = os.MkdirAll(pgConfDir, 0755)
	expectedPgConfPath := filepath.Join(pgConfDir, "99-pgsafe.conf")
	_ = os.WriteFile(expectedPgConfPath, []byte(planner.GeneratePostgresConf("main")), 0640)

	// Write repo conf
	_ = os.WriteFile(domain.ManagedConfFilePath, []byte(planner.GeneratePgBackRestConfFromPostcondition(defaultTestRepoPostcondition(), target)), 0640)

	// Write 4 systemd units
	stanza := "main"
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.service"), []byte(planner.GenerateBackupServiceContent(stanza, "full")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.service"), []byte(planner.GenerateBackupServiceContent(stanza, "diff")), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-full.timer"), []byte(planner.GenerateBackupTimerContent(stanza, "full", defaultTestSchedulePostcondition().FullOnCalendar)), 0644)
	_ = os.WriteFile(filepath.Join(tempDir, "pgsafe-backup-diff.timer"), []byte(planner.GenerateBackupTimerContent(stanza, "diff", defaultTestSchedulePostcondition().DiffOnCalendar)), 0644)

	mockC := &mockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "replica", SourceFile: expectedPgConfPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: expectedPgConfPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: planner.GenerateArchiveCommand("main"), SourceFile: expectedPgConfPath, SeqNo: 3, Applied: true},
		},
	}

	disc := &fakeDiscoverer{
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
					"wal_level":       {Source: "configuration file", SourceFile: "/etc/postgresql/16/main/postgresql.auto.conf"}, // Shadowed by auto.conf!
					"archive_mode":    {Source: "configuration file", SourceFile: expectedPgConfPath},
					"archive_command": {Source: "configuration file", SourceFile: expectedPgConfPath},
				},
			},
		},
	}

	execEngine := &executor.Executor{
		Runner: &fakeRunner{
			runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
				if name == "runuser" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte(`[{"name":"main","status":{"code":0},"db":[{"id":1,"system-id":` + target.SystemIdentifier + `}]}]`)}, nil
				}
				if name == "dpkg" {
					return exec.CommandResult{ExitCode: 0, Stdout: []byte("Status: install ok installed\n")}, nil
				}
				if name == "systemctl" {
					if len(args) > 1 && args[0] == "show" {
						return exec.CommandResult{
							ExitCode: 0,
							Stdout:   []byte("FragmentPath=" + filepath.Join(tempDir, args[1]) + "\nDropInPaths=\n"),
						}, nil
					}
					if len(args) > 1 && args[0] == "is-enabled" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("enabled\n")}, nil
					}
					if len(args) > 1 && args[0] == "is-active" {
						return exec.CommandResult{ExitCode: 0, Stdout: []byte("active\n")}, nil
					}
				}
				return exec.CommandResult{ExitCode: 0}, nil
			},
		},
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}
	executor.MockTestIdentity(execEngine)

	post := defaultTestPostcondition()
	post.ConfigPath = expectedPgConfPath

	doc := domain.PlanDocument{
		SchemaVersion:           2,
		TargetCluster:           target,
		PostgresPostcondition:   post,
		RepositoryPostcondition: defaultTestRepoPostcondition(),
		SchedulePostcondition:   defaultTestSchedulePostcondition(),
		Operations: []domain.Operation{
			{
				ID:       "install_pgbackrest",
				Kind:     domain.OpPackageInstall,
				Category: domain.CategoryPackages,
				Action:   domain.ActionAdd,
				Package: &domain.PackageOperation{
					Name:    "pgbackrest",
					Manager: "apt",
				},
			},
		},
	}

	report, err := execEngine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error on post-apply shadowing")
	}

	if report.Status != executor.ApplyStatusPartial {
		t.Errorf("expected status partial, got: %s", report.Status)
	}
	if report.ConfigurationStatus != "diverged" {
		t.Errorf("expected configuration_status diverged, got: %s", report.ConfigurationStatus)
	}
	if report.Error == nil || report.Error.Code != "postgres_setting_shadowed" {
		t.Errorf("expected postgres_setting_shadowed error, got: %+v", report.Error)
	}
}

func TestApplyReport_SchemaVersionIsOne(t *testing.T) {
	// Explicit contract test: PlanDocument is SchemaVersion 2, but ApplyReport is intentionally SchemaVersion 1.
	rep := executor.NewApplyReport("test-plan", domain.ClusterIdentifier{})
	if rep.SchemaVersion != 1 {
		t.Fatalf("expected ApplyReport.SchemaVersion == 1, got %d", rep.SchemaVersion)
	}
}


