package planner_test

import (
	"errors"
	"testing"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/planner"
)

func boolPtr(b bool) *bool {
	return &b
}

func TestPlanner_UnconfiguredToDesired_S3_Shared(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.2",
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
				DataDirectory:    "/var/lib/postgresql/16/main",
				SocketDirectory:  "/var/run/postgresql",
				Port:             5432,
				ClusterUser:      "postgres",
			},
			WAL: domain.WALFacts{
				Level:          "minimal",
				ArchiveMode:    "off",
				ArchiveCommand: "",
			},
			PgBackRest: domain.PgBackRestFacts{
				Installed:   false,
				Configured:  false,
				MatchStatus: domain.StanzaMatchNone,
			},
		},
		Host: domain.HostFacts{
			OSFamily:   "ubuntu",
			PkgManager: "apt",
			ConfigState: domain.ConfigState{
				ManagedFileExists: false,
			},
			SecretConfigState: domain.SecretConfigState{
				Exists: false,
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: false},
				FullTimer:   domain.UnitState{Exists: false},
				DiffService: domain.UnitState{Exists: false},
				DiffTimer:   domain.UnitState{Exists: false},
			},
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:        domain.RepoTypeS3,
			Bucket:      "pgsafe-backups-bucket",
			Region:      "us-east-1",
			Prefix:      "/db-backups",
			S3Auth:      domain.S3AuthShared,
			S3KeyEnv:    "AWS_ACCESS_KEY_ID",
			S3SecretEnv: "AWS_SECRET_ACCESS_KEY",
		},
		RetentionFull: 2,
		RetentionDiff: 7,
		Schedule: domain.BackupSchedule{
			FullOnCalendar: "Sun *-*-* 02:00:00",
			DiffOnCalendar: "Mon..Sat *-*-* 02:00:00",
		},
	}

	changes, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !changes.RequiresRestart {
		t.Errorf("expected RequiresRestart=true")
	}

	expectedOpIDs := []string{
		"install_pgbackrest",
		"set_wal_level",
		"enable_archive_mode",
		"set_archive_command",
		"write_pgbackrest_conf",
		"materialize_pgsafe_secrets",
		"create_stanza",
		"create_full_service",
		"create_full_timer",
		"create_diff_service",
		"create_diff_timer",
		"restart_postgresql",
	}

	opMap := make(map[string]domain.Operation)
	for _, op := range changes.Operations {
		opMap[op.ID] = op
	}

	for _, id := range expectedOpIDs {
		if _, ok := opMap[id]; !ok {
			t.Errorf("expected operation %s to be planned, but it was missing", id)
		}
	}

	// Verify typed operations and ApplyMode
	walOp := opMap["set_wal_level"]
	if walOp.PostgresSetting == nil || walOp.PostgresSetting.ApplyMode != domain.ApplyRestart {
		t.Errorf("expected ApplyRestart on set_wal_level: %+v", walOp.PostgresSetting)
	}

	archiveCmdOp := opMap["set_archive_command"]
	if archiveCmdOp.PostgresSetting == nil || archiveCmdOp.PostgresSetting.ApplyMode != domain.ApplyReload {
		t.Errorf("expected ApplyReload on set_archive_command: %+v", archiveCmdOp.PostgresSetting)
	}

	secretOp := opMap["materialize_pgsafe_secrets"]
	if secretOp.SecretMaterialize == nil || len(secretOp.SecretMaterialize.Bindings) != 2 {
		t.Fatalf("expected 2 Bindings on materialize_pgsafe_secrets, got: %+v", secretOp.SecretMaterialize)
	}
	if secretOp.SecretMaterialize.Bindings[0].SourceEnv != "AWS_ACCESS_KEY_ID" || secretOp.SecretMaterialize.Bindings[0].TargetKey != "repo1-s3-key" {
		t.Errorf("unexpected secret binding: %+v", secretOp.SecretMaterialize.Bindings[0])
	}
	if secretOp.SecretMaterialize.Path != domain.ManagedSecretsFilePath {
		t.Errorf("expected path %s, got %s", domain.ManagedSecretsFilePath, secretOp.SecretMaterialize.Path)
	}

	restartOp := opMap["restart_postgresql"]
	if restartOp.Service == nil || restartOp.Service.ServiceName != "postgresql@16-main.service" {
		t.Errorf("expected cluster-specific ServiceName on restart_postgresql: %+v", restartOp.Service)
	}
}

func TestPlanner_ReloadOnlyArchiveCommand(t *testing.T) {
	p := planner.NewPlanner()

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	pgFacts := domain.PostgresFacts{
		Running:          true,
		Inspectable:      true,
		MajorVersion:     16,
		ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
		ClusterName:      "main",
		ServiceUnit:      "postgresql@16-main.service",
		SystemIdentifier: "1234567890",
		DataDirectory:    "/var/lib/postgresql/16/main",
		Port:             5432,
		ClusterUser:      "postgres",
	}

	expectedConf := planner.GeneratePgBackRestConf(cfg, pgFacts)
	fullSvc := planner.GenerateBackupServiceContent("main", "full")
	fullTmr := planner.GenerateBackupTimerContent("main", "full", "Sun *-*-* 02:00:00")
	diffSvc := planner.GenerateBackupServiceContent("main", "diff")
	diffTmr := planner.GenerateBackupTimerContent("main", "diff", "Mon..Sat *-*-* 02:00:00")

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: pgFacts,
			WAL: domain.WALFacts{
				Level:          "replica",
				ArchiveMode:    "on",
				ArchiveCommand: "", // empty -> needs set_archive_command
			},
			PgBackRest: domain.PgBackRestFacts{
				Installed:        true,
				Configured:       true,
				Stanza:           "main",
				SystemIdentifier: "1234567890",
				MatchStatus:      domain.StanzaMatchMatched,
			},
		},
		Host: domain.HostFacts{
			OSFamily:   "debian",
			PkgManager: "apt",
			ConfigState: domain.ConfigState{
				ManagedFileExists: true,
				ManagedFilePath:   domain.ManagedConfFilePath,
				ManagedContent:    expectedConf,
				Permissions:       "0640",
				Owner:             "postgres",
				Group:             "postgres",
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: true, Content: fullSvc},
				FullTimer:   domain.UnitState{Exists: true, Content: fullTmr, Enabled: true},
				DiffService: domain.UnitState{Exists: true, Content: diffSvc},
				DiffTimer:   domain.UnitState{Exists: true, Content: diffTmr, Enabled: true},
			},
		},
	}

	changes, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if changes.RequiresRestart {
		t.Errorf("archive_command does not require restart, expected RequiresRestart=false")
	}
	if !changes.RequiresReload {
		t.Errorf("archive_command requires reload, expected RequiresReload=true")
	}

	if len(changes.Operations) != 2 {
		t.Fatalf("expected set_archive_command + reload_postgresql operations, got: %+v", changes.Operations)
	}

	if changes.Operations[0].ID != "set_archive_command" || changes.Operations[1].ID != "reload_postgresql" {
		t.Errorf("unexpected operations: %+v", changes.Operations)
	}
}

func TestPlanner_Idempotent_AlreadyDesired(t *testing.T) {
	p := planner.NewPlanner()

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:        domain.RepoTypeS3,
			Bucket:      "pgsafe-backups-bucket",
			Region:      "us-east-1",
			Prefix:      "/db-backups",
			S3Auth:      domain.S3AuthShared,
			S3KeyEnv:    "AWS_ACCESS_KEY_ID",
			S3SecretEnv: "AWS_SECRET_ACCESS_KEY",
		},
		RetentionFull: 2,
		RetentionDiff: 7,
		Schedule: domain.BackupSchedule{
			FullOnCalendar: "Sun *-*-* 02:00:00",
			DiffOnCalendar: "Mon..Sat *-*-* 02:00:00",
		},
	}

	pgFacts := domain.PostgresFacts{
		Running:          true,
		Inspectable:      true,
		Version:          "16.2",
		MajorVersion:     16,
		ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
		ClusterName:      "main",
		ServiceUnit:      "postgresql@16-main.service",
		SystemIdentifier: "1234567890",
		DataDirectory:    "/var/lib/postgresql/16/main",
		SocketDirectory:  "/var/run/postgresql",
		Port:             5432,
		ClusterUser:      "postgres",
	}

	expectedConf := planner.GeneratePgBackRestConf(cfg, pgFacts)
	fullSvc := planner.GenerateBackupServiceContent("main", "full")
	fullTmr := planner.GenerateBackupTimerContent("main", "full", cfg.Schedule.FullOnCalendar)
	diffSvc := planner.GenerateBackupServiceContent("main", "diff")
	diffTmr := planner.GenerateBackupTimerContent("main", "diff", cfg.Schedule.DiffOnCalendar)

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: pgFacts,
			WAL: domain.WALFacts{
				Level:          "replica",
				ArchiveMode:    "on",
				ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
			},
			PgBackRest: domain.PgBackRestFacts{
				Installed:        true,
				Configured:       true,
				Stanza:           "main",
				SystemIdentifier: "1234567890",
				MatchStatus:      domain.StanzaMatchMatched,
				RepositoryOK:     boolPtr(true),
			},
		},
		Host: domain.HostFacts{
			OSFamily:   "debian",
			PkgManager: "apt",
			ConfigState: domain.ConfigState{
				ManagedFileExists: true,
				ManagedFilePath:   domain.ManagedConfFilePath,
				ManagedContent:    expectedConf,
				Permissions:       "0640",
				Owner:             "postgres",
				Group:             "postgres",
			},
			SecretConfigState: domain.SecretConfigState{
				Exists:      true,
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "postgres",
				Group:       "postgres",
				Permissions: "0640",
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: true, Content: fullSvc},
				FullTimer:   domain.UnitState{Exists: true, Content: fullTmr, Enabled: true},
				DiffService: domain.UnitState{Exists: true, Content: diffSvc},
				DiffTimer:   domain.UnitState{Exists: true, Content: diffTmr, Enabled: true},
			},
		},
	}

	changes, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(changes.Operations) != 0 {
		t.Errorf("expected 0 operations for already-desired state, got %d operations: %+v", len(changes.Operations), changes.Operations)
	}
	if changes.RequiresRestart || changes.RequiresReload {
		t.Errorf("expected RequiresRestart=false and RequiresReload=false for already-desired state")
	}
}

func TestPlanner_GroupMismatch_TriggersFileWrite(t *testing.T) {
	p := planner.NewPlanner()

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	pgFacts := domain.PostgresFacts{
		Running:          true,
		Inspectable:      true,
		MajorVersion:     16,
		ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
		ClusterName:      "main",
		ServiceUnit:      "postgresql@16-main.service",
		SystemIdentifier: "1234567890",
	}

	expectedConf := planner.GeneratePgBackRestConf(cfg, pgFacts)
	fullSvc := planner.GenerateBackupServiceContent("main", "full")
	fullTmr := planner.GenerateBackupTimerContent("main", "full", "Sun *-*-* 02:00:00")
	diffSvc := planner.GenerateBackupServiceContent("main", "diff")
	diffTmr := planner.GenerateBackupTimerContent("main", "diff", "Mon..Sat *-*-* 02:00:00")

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: pgFacts,
			WAL: domain.WALFacts{
				Level:          "replica",
				ArchiveMode:    "on",
				ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
			},
			PgBackRest: domain.PgBackRestFacts{
				Installed:        true,
				Configured:       true,
				Stanza:           "main",
				SystemIdentifier: "1234567890",
				MatchStatus:      domain.StanzaMatchMatched,
			},
		},
		Host: domain.HostFacts{
			OSFamily:   "debian",
			PkgManager: "apt",
			ConfigState: domain.ConfigState{
				ManagedFileExists: true,
				ManagedFilePath:   domain.ManagedConfFilePath,
				ManagedContent:    expectedConf,
				Permissions:       "0640",
				Owner:             "postgres",
				Group:             "root", // Bad group!
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: true, Content: fullSvc},
				FullTimer:   domain.UnitState{Exists: true, Content: fullTmr, Enabled: true},
				DiffService: domain.UnitState{Exists: true, Content: diffSvc},
				DiffTimer:   domain.UnitState{Exists: true, Content: diffTmr, Enabled: true},
			},
		},
	}

	changes, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var foundFileWrite bool
	for _, op := range changes.Operations {
		if op.ID == "write_pgbackrest_conf" {
			foundFileWrite = true
			if op.File.Group != "postgres" {
				t.Errorf("expected target group postgres on write_pgbackrest_conf: %+v", op.File)
			}
		}
	}
	if !foundFileWrite {
		t.Errorf("expected write_pgbackrest_conf operation to fix group mismatch")
	}
}

func TestPlanner_SystemdInspectionError_BlocksPlanning(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
			SystemdState: domain.SystemdState{
				FullTimer: domain.UnitState{
					InspectionError: "systemctl is-active failed: DBus connection lost",
				},
			},
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error when systemd unit has inspection error")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "systemd_inspection_failed" {
		t.Errorf("expected error code systemd_inspection_failed, got: %v", err)
	}
}

func TestPlanner_ClusterIdentityUnresolved(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/custom/path/postgresql.conf",
				ClusterName:      "",
				ServiceUnit:      "",
				SystemIdentifier: "1234567890",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
		},
	}

	cfg := domain.DesiredConfig{
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error when cluster identity cannot be resolved")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "cluster_identity_unresolved" {
		t.Errorf("expected error code cluster_identity_unresolved, got: %v", err)
	}
}

func TestPlanner_SharedS3MissingCredentialsEnv(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
		},
	}

	cfg := domain.DesiredConfig{
		Repository: domain.RepositoryConfig{
			Type:     domain.RepoTypeS3,
			Bucket:   "my-bucket",
			S3Auth:   domain.S3AuthShared,
			S3KeyEnv: "",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error when s3-key-env is missing for shared auth")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "s3_key_env_required" {
		t.Errorf("expected error code s3_key_env_required, got: %v", err)
	}
}

func TestPlanner_InvalidS3AuthMode(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
		},
	}

	cfg := domain.DesiredConfig{
		Repository: domain.RepositoryConfig{
			Type:   domain.RepoTypeS3,
			Bucket: "my-bucket",
			S3Auth: "banana",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error on unsupported S3 auth mode")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "s3_auth_unsupported" {
		t.Errorf("expected error code s3_auth_unsupported, got: %v", err)
	}
}

func TestPlanner_ExistingArchiveCommandConflict(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
			WAL: domain.WALFacts{
				Level:          "replica",
				ArchiveMode:    "on",
				ArchiveCommand: "/usr/bin/wal-g wal-push %p",
			},
			PgBackRest: domain.PgBackRestFacts{
				Installed: true,
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error on foreign archive_command conflict")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "archive_command_conflict" {
		t.Errorf("expected error code archive_command_conflict, got: %v", err)
	}
}

func TestPlanner_InspectionError_BlocksPlanning(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
			WAL: domain.WALFacts{
				InspectionError: "permission denied reading wal settings",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error when WAL has inspection error")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "wal_inspection_failed" {
		t.Errorf("expected error code wal_inspection_failed, got: %v", err)
	}
}

func TestPlanner_UnmanagedConfigConflict(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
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
				SystemIdentifier: "1234567890",
				MatchStatus:      domain.StanzaMatchMatched,
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
			ConfigState: domain.ConfigState{
				ManagedFileExists: false,
			},
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error when stanza is configured in unmanaged config")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "existing_pgbackrest_config_unmanaged" {
		t.Errorf("expected error code existing_pgbackrest_config_unmanaged, got: %v", err)
	}
}

func TestPlanner_UnsupportedOS(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "fedora",
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:      domain.RepoTypePosix,
			PosixPath: "/var/lib/pgbackrest",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error on unsupported OS")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "unsupported_os" {
		t.Errorf("expected error code unsupported_os, got: %v", err)
	}
}

func TestPlanner_UnsupportedRepoType(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type: "banana",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error on unsupported repo type")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "repository_type_unsupported" {
		t.Errorf("expected error code repository_type_unsupported, got: %v", err)
	}
}
