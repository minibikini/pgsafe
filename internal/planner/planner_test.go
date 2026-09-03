package planner_test

import (
	"errors"
	"fmt"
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
			PostgresConfigState: domain.PostgresConfigState{
				Path:   "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
				Exists: false,
			},
			SecretConfigState: domain.SecretConfigState{
				Exists: false,
			},
			SecretSource: domain.SecretSourceState{
				Available:              true,
				ExistingContentMatches: false,
				Bindings: []domain.ResolvedSecretBinding{
					{
						SourceEnv:         "AWS_ACCESS_KEY_ID",
						TargetKey:         "repo1-s3-key",
						SourceFingerprint: "fp_key_123",
						MatchesExisting:   false,
					},
					{
						SourceEnv:         "AWS_SECRET_ACCESS_KEY",
						TargetKey:         "repo1-s3-key-secret",
						SourceFingerprint: "fp_sec_456",
						MatchesExisting:   false,
					},
				},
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
		"remove_default_pgbackrest_conf",
		"write_postgres_conf",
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

	// Verify postgres.config_write and root:postgres 0640
	pgConfOp := opMap["write_postgres_conf"]
	if pgConfOp.Kind != domain.OpPostgresConfigWrite {
		t.Errorf("expected OpPostgresConfigWrite kind, got: %s", pgConfOp.Kind)
	}
	if pgConfOp.PostgresConfig == nil {
		t.Fatalf("expected PostgresConfig struct to be non-nil")
	}
	if pgConfOp.PostgresConfig.Path != "/etc/postgresql/16/main/conf.d/99-pgsafe.conf" {
		t.Errorf("expected path /etc/postgresql/16/main/conf.d/99-pgsafe.conf, got: %s", pgConfOp.PostgresConfig.Path)
	}
	if pgConfOp.PostgresConfig.Owner != "root" || pgConfOp.PostgresConfig.Group != "postgres" || pgConfOp.PostgresConfig.Permissions != "0640" {
		t.Errorf("expected root:postgres 0640 on write_postgres_conf, got: %+v", pgConfOp.PostgresConfig)
	}
	if len(pgConfOp.PostgresConfig.Settings) != 3 {
		t.Errorf("expected 3 settings in write_postgres_conf, got %d", len(pgConfOp.PostgresConfig.Settings))
	}

	confOp := opMap["write_pgbackrest_conf"]
	if confOp.File.Owner != "root" || confOp.File.Group != "postgres" || confOp.File.Permissions != "0640" {
		t.Errorf("expected root:postgres 0640 on write_pgbackrest_conf, got: %+v", confOp.File)
	}

	secretOp := opMap["materialize_pgsafe_secrets"]
	if secretOp.SecretMaterialize == nil || len(secretOp.SecretMaterialize.Bindings) != 2 {
		t.Fatalf("expected 2 Bindings on materialize_pgsafe_secrets, got: %+v", secretOp.SecretMaterialize)
	}
	if secretOp.SecretMaterialize.Owner != "root" || secretOp.SecretMaterialize.Group != "postgres" || secretOp.SecretMaterialize.Permissions != "0640" {
		t.Errorf("expected root:postgres 0640 on materialize_pgsafe_secrets, got: %+v", secretOp.SecretMaterialize)
	}
	if secretOp.SecretMaterialize.Bindings[0].SourceFingerprint != "fp_key_123" {
		t.Errorf("expected fingerprint fp_key_123, got: %s", secretOp.SecretMaterialize.Bindings[0].SourceFingerprint)
	}

	enableOp := opMap["enable_start_full_timer"]
	if enableOp.Kind != domain.OpSystemdUnitEnableStart {
		t.Errorf("expected OpSystemdUnitEnableStart for full timer, got: %+v", enableOp)
	}
}

func TestPlanner_PostgresAutoConfShadowingConflict_BlocksPlanning(t *testing.T) {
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
				SettingSources: map[string]domain.SettingSourceFact{
					"archive_mode": {
						Name:       "archive_mode",
						Value:      "on",
						SourceFile: "/var/lib/postgresql/16/main/postgresql.auto.conf",
					},
				},
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
			PostgresConfigState: domain.PostgresConfigState{
				Path: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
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
		t.Fatalf("expected error when setting is shadowed by postgresql.auto.conf")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "postgres_setting_conflict" {
		t.Errorf("expected error code postgres_setting_conflict, got: %v", err)
	}
}

func TestPlanner_IncludeDirUnavailable_BlocksPlanning(t *testing.T) {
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
			PostgresConfigState: domain.PostgresConfigState{
				Path: "", // No active include_dir 'conf.d'!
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
		t.Fatalf("expected error when include_dir is unavailable")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "postgres_include_dir_unavailable" {
		t.Errorf("expected error code postgres_include_dir_unavailable, got: %v", err)
	}
}

func TestPlanner_SecretSourceUnavailable_BlocksPlanning(t *testing.T) {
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
			PostgresConfigState: domain.PostgresConfigState{
				Path: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
			},
			SecretSource: domain.SecretSourceState{
				Available:      false,
				UnavailableEnv: "AWS_ACCESS_KEY_ID",
			},
		},
	}

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:        domain.RepoTypeS3,
			Bucket:      "my-bucket",
			S3Auth:      domain.S3AuthShared,
			S3KeyEnv:    "AWS_ACCESS_KEY_ID",
			S3SecretEnv: "AWS_SECRET_ACCESS_KEY",
		},
	}

	_, err := p.Plan(state, cfg)
	if err == nil {
		t.Fatalf("expected error when secret source is unavailable")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "secret_source_unavailable" {
		t.Errorf("expected error code secret_source_unavailable, got: %v", err)
	}
}

func TestPlanner_SecretExtraneousDirectives_TriggersRematerialize(t *testing.T) {
	p := planner.NewPlanner()

	cfg := domain.DesiredConfig{
		Stanza: "main",
		Repository: domain.RepositoryConfig{
			Type:        domain.RepoTypeS3,
			Bucket:      "my-bucket",
			S3Auth:      domain.S3AuthShared,
			S3KeyEnv:    "MY_AWS_KEY",
			S3SecretEnv: "MY_AWS_SEC",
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
	expectedPgConf := planner.GeneratePostgresConf("main")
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
				Owner:             "root",
				Group:             "postgres",
			},
			PostgresConfigState: domain.PostgresConfigState{
				Exists:      true,
				Path:        "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
				Content:     expectedPgConf,
				Permissions: "0640",
				Owner:       "root",
				Group:       "postgres",
			},
			SecretConfigState: domain.SecretConfigState{
				Exists:      true,
				Path:        domain.ManagedSecretsFilePath,
				Hash:        "oldhash123",
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
			},
			SecretSource: domain.SecretSourceState{
				Available:              true,
				ExistingContentMatches: false, // File has extra foreign directives!
				Bindings: []domain.ResolvedSecretBinding{
					{
						SourceEnv:         "MY_AWS_KEY",
						TargetKey:         "repo1-s3-key",
						SourceFingerprint: "fp_key",
						MatchesExisting:   true,
					},
					{
						SourceEnv:         "MY_AWS_SEC",
						TargetKey:         "repo1-s3-key-secret",
						SourceFingerprint: "fp_sec",
						MatchesExisting:   true,
					},
				},
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: true, Content: fullSvc},
				FullTimer:   domain.UnitState{Exists: true, Content: fullTmr, Enabled: true, Active: true},
				DiffService: domain.UnitState{Exists: true, Content: diffSvc},
				DiffTimer:   domain.UnitState{Exists: true, Content: diffTmr, Enabled: true, Active: true},
			},
		},
	}

	changes, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(changes.Operations) != 1 {
		t.Fatalf("expected exactly 1 operation for secret rematerialization, got: %+v", changes.Operations)
	}

	op := changes.Operations[0]
	if op.Kind != domain.OpSecretMaterialize || op.Action != domain.ActionModify {
		t.Errorf("expected secret.materialize with ActionModify, got: %+v", op)
	}
	if op.SecretMaterialize.ExpectedHash != "oldhash123" {
		t.Errorf("expected ExpectedHash=oldhash123, got: %+v", op.SecretMaterialize)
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
			S3KeyEnv:    "MY_KEY",
			S3SecretEnv: "MY_SEC",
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
		SettingSources: map[string]domain.SettingSourceFact{
			"wal_level": {
				Name:       "wal_level",
				Value:      "replica",
				SourceFile: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
			},
			"archive_mode": {
				Name:       "archive_mode",
				Value:      "on",
				SourceFile: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
			},
			"archive_command": {
				Name:       "archive_command",
				Value:      "pgbackrest --stanza=main archive-push %p",
				SourceFile: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
			},
		},
	}

	expectedConf := planner.GeneratePgBackRestConf(cfg, pgFacts)
	expectedPgConf := planner.GeneratePostgresConf("main")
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
				Owner:             "root",
				Group:             "postgres",
			},
			PostgresConfigState: domain.PostgresConfigState{
				Exists:      true,
				Path:        "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
				Content:     expectedPgConf,
				Permissions: "0640",
				Owner:       "root",
				Group:       "postgres",
			},
			SecretConfigState: domain.SecretConfigState{
				Exists:      true,
				Path:        domain.ManagedSecretsFilePath,
				Owner:       "root",
				Group:       "postgres",
				Permissions: "0640",
			},
			SecretSource: domain.SecretSourceState{
				Available:              true,
				ExistingContentMatches: true,
				Bindings: []domain.ResolvedSecretBinding{
					{
						SourceEnv:         "MY_KEY",
						TargetKey:         "repo1-s3-key",
						SourceFingerprint: "fp_key",
						MatchesExisting:   true,
					},
					{
						SourceEnv:         "MY_SEC",
						TargetKey:         "repo1-s3-key-secret",
						SourceFingerprint: "fp_sec",
						MatchesExisting:   true,
					},
				},
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: true, Content: fullSvc},
				FullTimer:   domain.UnitState{Exists: true, Content: fullTmr, Enabled: true, Active: true},
				DiffService: domain.UnitState{Exists: true, Content: diffSvc},
				DiffTimer:   domain.UnitState{Exists: true, Content: diffTmr, Enabled: true, Active: true},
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

func TestPlanner_SecretRemoveLifecycle_WhenSwitchingToPosix(t *testing.T) {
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
	expectedPgConf := planner.GeneratePostgresConf("main")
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
				Owner:             "root",
				Group:             "postgres",
			},
			PostgresConfigState: domain.PostgresConfigState{
				Exists:      true,
				Path:        "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
				Content:     expectedPgConf,
				Permissions: "0640",
				Owner:       "root",
				Group:       "postgres",
			},
			SecretConfigState: domain.SecretConfigState{
				Exists: true, // Leftover secret file from previous shared S3 config!
				Path:   domain.ManagedSecretsFilePath,
				Hash:   "secrethash999",
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: true, Content: fullSvc},
				FullTimer:   domain.UnitState{Exists: true, Content: fullTmr, Enabled: true, Active: true},
				DiffService: domain.UnitState{Exists: true, Content: diffSvc},
				DiffTimer:   domain.UnitState{Exists: true, Content: diffTmr, Enabled: true, Active: true},
			},
		},
	}

	changes, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(changes.Operations) != 1 {
		t.Fatalf("expected 1 operation for secret removal, got: %+v", changes.Operations)
	}

	op := changes.Operations[0]
	if op.Kind != domain.OpSecretRemove || op.Action != domain.ActionRemove {
		t.Errorf("expected secret.remove operation, got: %+v", op)
	}
	if op.SecretRemove.ExpectedHash != "secrethash999" {
		t.Errorf("expected ExpectedHash=secrethash999 on secret.remove: %+v", op.SecretRemove)
	}
}

func TestPlanner_InactiveTimer_TriggersSystemdUnitWrite(t *testing.T) {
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
				ManagedContent:    planner.GeneratePgBackRestConf(cfg, pgFacts),
				Permissions:       "0640",
				Owner:             "root",
				Group:             "postgres",
			},
			PostgresConfigState: domain.PostgresConfigState{
				Exists:      true,
				Path:        "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
				Content:     planner.GeneratePostgresConf("main"),
				Permissions: "0640",
				Owner:       "root",
				Group:       "postgres",
			},
			SystemdState: domain.SystemdState{
				FullService: domain.UnitState{Exists: true, Content: fullSvc},
				FullTimer:   domain.UnitState{Exists: true, Content: fullTmr, Enabled: true, Active: false}, // Inactive!
				DiffService: domain.UnitState{Exists: true, Content: diffSvc},
				DiffTimer:   domain.UnitState{Exists: true, Content: diffTmr, Enabled: true, Active: true},
			},
		},
	}

	changes, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var foundEnable bool
	for _, op := range changes.Operations {
		if op.ID == "enable_start_full_timer" {
			foundEnable = true
			if op.Kind != domain.OpSystemdUnitEnableStart {
				t.Errorf("expected OpSystemdUnitEnableStart on enable_start_full_timer: %+v", op)
			}
		}
	}
	if !foundEnable {
		t.Errorf("expected enable_start_full_timer operation for inactive timer")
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
			PostgresConfigState: domain.PostgresConfigState{
				Path: "/custom/path/conf.d/99-pgsafe.conf",
			},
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
			PostgresConfigState: domain.PostgresConfigState{
				Path: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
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
		t.Fatalf("expected error on foreign archive_command conflict")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "archive_command_conflict" {
		t.Errorf("expected error code archive_command_conflict, got: %v", err)
	}
}

func TestPlanner_ArchiveModeOff_ForeignArchiveCommand_Refused(t *testing.T) {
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
				SettingSources: map[string]domain.SettingSourceFact{
					"archive_command": {
						Name:       "archive_command",
						Value:      "/usr/bin/custom-archiver %p",
						Source:     "configuration file",
						SourceFile: "/etc/postgresql/16/main/conf.d/foreign.conf",
					},
				},
			},
			WAL: domain.WALFacts{
				Level:          "replica",
				ArchiveMode:    "off",
				ArchiveCommand: "/usr/bin/custom-archiver %p",
			},
			PgBackRest: domain.PgBackRestFacts{
				Installed: true,
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
			PostgresConfigState: domain.PostgresConfigState{
				Path: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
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
		t.Fatalf("expected error on foreign archive_command conflict when archive_mode=off")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "archive_command_conflict" {
		t.Errorf("expected error code archive_command_conflict, got: %v", err)
	}
}

func TestPlanner_FreshPostgresDefaultArchiveCommand_Success(t *testing.T) {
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
				SettingSources: map[string]domain.SettingSourceFact{
					"archive_command": {
						Name:   "archive_command",
						Value:  "",
						Source: "default",
					},
					"archive_mode": {
						Name:   "archive_mode",
						Value:  "off",
						Source: "default",
					},
					"wal_level": {
						Name:   "wal_level",
						Value:  "replica",
						Source: "default",
					},
				},
			},
			WAL: domain.WALFacts{
				Level:          "replica",
				ArchiveMode:    "off",
				ArchiveCommand: "",
			},
			PgBackRest: domain.PgBackRestFacts{
				Installed: true,
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
			PostgresConfigState: domain.PostgresConfigState{
				Path: "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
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

	doc, err := p.Plan(state, cfg)
	if err != nil {
		t.Fatalf("expected plan to succeed on fresh default archive_command, got error: %v", err)
	}
	if len(doc.Operations) == 0 {
		t.Errorf("expected plan operations to be generated, got 0")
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

func TestPlanner_DefaultConfigInspectionError_BlocksPlanning(t *testing.T) {
	p := planner.NewPlanner()

	state := domain.PlanningState{
		Recovery: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				Version:          "16.1",
				MajorVersion:     16,
				ConfigFile:       "/etc/postgresql/16/main/postgresql.conf",
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
		},
		Host: domain.HostFacts{
			OSFamily: "debian",
			ConfigState: domain.ConfigState{
				InspectionError: fmt.Sprintf("cannot inspect default pgBackRest config %s: permission denied", domain.DefaultPgBackRestConfPath),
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
		t.Fatalf("expected planning to fail when default config inspection error is present")
	}

	var opErr *domain.OpError
	if !errors.As(err, &opErr) || opErr.Code != "config_inspection_failed" {
		t.Fatalf("expected config_inspection_failed, got: %v", err)
	}
}
