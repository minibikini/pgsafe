package planner

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/minibikini/pgsafe/internal/domain"
)

type Planner interface {
	Plan(state domain.PlanningState, cfg domain.DesiredConfig) (domain.PlannedChanges, error)
}

type DefaultPlanner struct{}

func NewPlanner() *DefaultPlanner {
	return &DefaultPlanner{}
}

func (p *DefaultPlanner) Plan(state domain.PlanningState, cfg domain.DesiredConfig) (domain.PlannedChanges, error) {
	var changes domain.PlannedChanges

	// 1. Host OS validation (no fallback to debian)
	osFamily := state.Host.OSFamily
	if osFamily != "debian" && osFamily != "ubuntu" {
		return changes, &domain.OpError{
			Code:    "unsupported_os",
			Message: fmt.Sprintf("unsupported OS %q; pgsafe only supports Debian and Ubuntu", osFamily),
		}
	}

	// 2. Inspection Errors & Unknown != False
	if state.Host.ConfigState.InspectionError != "" {
		return changes, &domain.OpError{
			Code:    "config_inspection_failed",
			Message: fmt.Sprintf("cannot plan: %s", state.Host.ConfigState.InspectionError),
		}
	}
	if state.Host.PostgresConfigState.InspectionError != "" {
		return changes, &domain.OpError{
			Code:    "config_inspection_failed",
			Message: fmt.Sprintf("cannot plan: %s", state.Host.PostgresConfigState.InspectionError),
		}
	}
	if state.Host.SecretConfigState.InspectionError != "" {
		return changes, &domain.OpError{
			Code:    "config_inspection_failed",
			Message: fmt.Sprintf("cannot plan: %s", state.Host.SecretConfigState.InspectionError),
		}
	}
	if state.Host.SecretSource.InspectionError != "" {
		return changes, &domain.OpError{
			Code:    "secret_source_failed",
			Message: fmt.Sprintf("cannot plan: %s", state.Host.SecretSource.InspectionError),
		}
	}
	if err := checkUnitInspection(state.Host.SystemdState); err != nil {
		return changes, err
	}
	if state.Recovery.WAL.InspectionError != "" {
		return changes, &domain.OpError{
			Code:    "wal_inspection_failed",
			Message: fmt.Sprintf("cannot plan: WAL inspection failed: %s", state.Recovery.WAL.InspectionError),
		}
	}
	if state.Recovery.PgBackRest.InspectionError != "" {
		return changes, &domain.OpError{
			Code:    "pgbackrest_inspection_failed",
			Message: fmt.Sprintf("cannot plan: pgBackRest inspection failed: %s", state.Recovery.PgBackRest.InspectionError),
		}
	}

	// 3. PostgreSQL Cluster Validation & Deterministic Identity (Zero guessing)
	pg := state.Recovery.Postgres
	if !pg.Running || !pg.Inspectable {
		return changes, &domain.OpError{
			Code:    domain.ErrCodeDiscoveryFailed,
			Message: "target PostgreSQL cluster is not running or cannot be inspected",
			Detail:  pg.InspectionError,
		}
	}

	if pg.MajorVersion < 15 || pg.MajorVersion > 18 {
		return changes, &domain.OpError{
			Code:    "unsupported_postgres_version",
			Message: fmt.Sprintf("PostgreSQL major version %d is not supported (supported: 15-18)", pg.MajorVersion),
		}
	}

	if pg.ClusterName == "" || pg.ServiceUnit == "" {
		return changes, &domain.OpError{
			Code:    "cluster_identity_unresolved",
			Message: fmt.Sprintf("cannot deterministically resolve PostgreSQL cluster name and service unit from config_file %q", pg.ConfigFile),
		}
	}

	if cfg.Stanza == "" {
		cfg.Stanza = pg.ClusterName
	}
	if cfg.Schedule.FullOnCalendar == "" {
		cfg.Schedule.FullOnCalendar = "Sun *-*-* 02:00:00"
	}
	if cfg.Schedule.DiffOnCalendar == "" {
		cfg.Schedule.DiffOnCalendar = "Mon..Sat *-*-* 02:00:00"
	}

	// 4. PostgreSQL include_dir and postgresql.auto.conf Shadowing Invariants
	if state.Host.PostgresConfigState.Path == "" {
		return changes, &domain.OpError{
			Code:    "postgres_include_dir_unavailable",
			Message: fmt.Sprintf("cannot plan: PostgreSQL configuration at %q does not have an active include_dir = 'conf.d'", pg.ConfigFile),
		}
	}

	// Check if any managed parameter is shadowed by postgresql.auto.conf (ALTER SYSTEM)
	for _, param := range []string{"wal_level", "archive_mode", "archive_command"} {
		if src, ok := pg.SettingSources[param]; ok {
			if strings.Contains(src.SourceFile, "postgresql.auto.conf") {
				return changes, &domain.OpError{
					Code:    "postgres_setting_conflict",
					Message: fmt.Sprintf("cannot manage %s safely: current effective value is controlled by %s (ALTER SYSTEM); pgsafe will not overwrite configuration it does not own. Resolve the conflicting setting first with: ALTER SYSTEM RESET %s;", param, src.SourceFile, param),
				}
			}
		}
	}

	// 5. Repository & S3 Auth Validation
	if cfg.Repository.Type == "" {
		return changes, &domain.OpError{
			Code:    "repository_not_configured",
			Message: "planning blocked: backup repository is not configured",
		}
	}

	switch cfg.Repository.Type {
	case domain.RepoTypeS3:
		if cfg.Repository.Bucket == "" {
			return changes, &domain.OpError{
				Code:    "repository_invalid",
				Message: "planning blocked: S3 bucket name is required",
			}
		}
		switch cfg.Repository.S3Auth {
		case domain.S3AuthAuto:
			// valid
		case domain.S3AuthShared:
			if cfg.Repository.S3KeyEnv == "" {
				return changes, &domain.OpError{
					Code:    "s3_key_env_required",
					Message: "s3-key-env is required when s3-auth is shared",
				}
			}
			if cfg.Repository.S3SecretEnv == "" {
				return changes, &domain.OpError{
					Code:    "s3_secret_env_required",
					Message: "s3-secret-env is required when s3-auth is shared",
				}
			}
			if !state.Host.SecretSource.Available {
				return changes, &domain.OpError{
					Code:    "secret_source_unavailable",
					Message: fmt.Sprintf("required secret source environment variable %q is missing or empty", state.Host.SecretSource.UnavailableEnv),
				}
			}
		default:
			return changes, &domain.OpError{
				Code:    "s3_auth_unsupported",
				Message: fmt.Sprintf("unsupported S3 auth mode %q (supported: auto, shared)", cfg.Repository.S3Auth),
			}
		}
	case domain.RepoTypePosix:
		if cfg.Repository.PosixPath == "" {
			return changes, &domain.OpError{
				Code:    "repository_invalid",
				Message: "planning blocked: POSIX repository path is required",
			}
		}
	default:
		return changes, &domain.OpError{
			Code:    "repository_type_unsupported",
			Message: fmt.Sprintf("unsupported repository type %q (supported: s3, posix)", cfg.Repository.Type),
		}
	}

	// 6. Unmanaged existing pgBackRest config conflict
	if state.Recovery.PgBackRest.Configured && !state.Host.ConfigState.ManagedFileExists {
		return changes, &domain.OpError{
			Code:    "existing_pgbackrest_config_unmanaged",
			Message: fmt.Sprintf("pgBackRest stanza %q is configured in an unmanaged config file; pgsafe will not overwrite unmanaged configs", state.Recovery.PgBackRest.Stanza),
		}
	}

	// 7. Existing archive_command conflict
	wal := state.Recovery.WAL
	expectedArchiveCmd := fmt.Sprintf("pgbackrest --stanza=%s archive-push %%p", cfg.Stanza)
	if wal.ArchiveCommand != "" && wal.ArchiveCommand != "(disabled)" && wal.ArchiveCommand != expectedArchiveCmd {
		return changes, &domain.OpError{
			Code:    "archive_command_conflict",
			Message: fmt.Sprintf("existing archive_command is non-empty (%q); refusing to overwrite foreign archiver", wal.ArchiveCommand),
		}
	}
	if src, ok := pg.SettingSources["archive_command"]; ok {
		if src.Value != "" && src.Value != "(disabled)" && src.Value != expectedArchiveCmd {
			return changes, &domain.OpError{
				Code:    "archive_command_conflict",
				Message: fmt.Sprintf("existing archive_command is non-empty (%q); refusing to overwrite foreign archiver", src.Value),
			}
		}
	}

	changes.TargetCluster = domain.ClusterIdentifier{
		MajorVersion:     pg.MajorVersion,
		SystemIdentifier: pg.SystemIdentifier,
		ClusterName:      pg.ClusterName,
		ServiceUnit:      pg.ServiceUnit,
		SocketDirectory:  pg.SocketDirectory,
		DataDirectory:    pg.DataDirectory,
		Port:             pg.Port,
		ClusterUser:      pg.ClusterUser,
	}

	var ops []domain.Operation
	var needsRestart bool
	var needsReload bool

	// 8. Package installation
	if !state.Recovery.PgBackRest.Installed {
		ops = append(ops, domain.Operation{
			ID:       "install_pgbackrest",
			Kind:     domain.OpPackageInstall,
			Category: domain.CategoryPackages,
			Action:   domain.ActionAdd,
			Summary:  "pgbackrest",
			Package: &domain.PackageOperation{
				Name:    "pgbackrest",
				Manager: state.Host.PkgManager,
			},
		})
	}

	// 8b. Default unconfigured pgBackRest package template cleanup (/etc/pgbackrest.conf)
	if !state.Recovery.PgBackRest.Installed || state.Host.ConfigState.DefaultFileExists {
		ops = append(ops, domain.Operation{
			ID:       "remove_default_pgbackrest_conf",
			Kind:     domain.OpPgBackRestDefaultConfigRemove,
			Category: domain.CategoryFiles,
			Action:   domain.ActionRemove,
			Summary:  domain.DefaultPgBackRestConfPath,
			DefaultConfigRemove: &domain.DefaultConfigRemoveOperation{
				Path: domain.DefaultPgBackRestConfPath,
			},
		})
	}

	expectedPgConfPath := fmt.Sprintf("%s/%d/%s/conf.d/99-pgsafe.conf", domain.PostgresConfigBaseDir, pg.MajorVersion, pg.ClusterName)
	expectedPgConf := GeneratePostgresConf(cfg.Stanza)
	pgConfNeedsWrite := !state.Host.PostgresConfigState.Exists ||
		strings.TrimSpace(state.Host.PostgresConfigState.Content) != strings.TrimSpace(expectedPgConf) ||
		state.Host.PostgresConfigState.Permissions != "0640" ||
		state.Host.PostgresConfigState.Owner != "root" ||
		state.Host.PostgresConfigState.Group != "postgres"

	contentDiffers := !state.Host.PostgresConfigState.Exists ||
		strings.TrimSpace(state.Host.PostgresConfigState.Content) != strings.TrimSpace(expectedPgConf)

	// Determine if restart or reload is required:
	// 1. Postmaster context parameters (wal_level, archive_mode):
	// Must restart if value is not desired OR if effective ownership (sourcefile) is not yet 99-pgsafe.conf
	walLevelSrc := pg.SettingSources["wal_level"].SourceFile
	archiveModeSrc := pg.SettingSources["archive_mode"].SourceFile

	if (wal.Level != "replica" && wal.Level != "logical") || (contentDiffers && walLevelSrc != expectedPgConfPath) {
		needsRestart = true
	}
	if (wal.ArchiveMode != "on" && wal.ArchiveMode != "always") || (contentDiffers && archiveModeSrc != expectedPgConfPath) {
		needsRestart = true
	}

	// 2. SIGHUP context parameters (archive_command):
	// Can reload if value or ownership is not yet desired, provided restart wasn't already triggered
	archiveCmdSrc := pg.SettingSources["archive_command"].SourceFile
	if wal.ArchiveCommand != expectedArchiveCmd || (contentDiffers && archiveCmdSrc != expectedPgConfPath) {
		needsReload = true
	}

	if pgConfNeedsWrite {
		action := domain.ActionAdd
		mustNotExist := true
		expectedHash := ""
		if state.Host.PostgresConfigState.Exists {
			action = domain.ActionModify
			mustNotExist = false
			expectedHash = state.Host.PostgresConfigState.Hash
		}

		settings := []domain.PostgresSettingOperation{
			{
				Name:            "wal_level",
				Before:          wal.Level,
				After:           "replica",
				ApplyMode:       domain.ApplyRestart,
				RequiresRestart: wal.Level != "replica" && wal.Level != "logical",
			},
			{
				Name:            "archive_mode",
				Before:          wal.ArchiveMode,
				After:           "on",
				ApplyMode:       domain.ApplyRestart,
				RequiresRestart: wal.ArchiveMode != "on" && wal.ArchiveMode != "always",
			},
			{
				Name:            "archive_command",
				Before:          wal.ArchiveCommand,
				After:           expectedArchiveCmd,
				ApplyMode:       domain.ApplyReload,
				RequiresRestart: false,
			},
		}

		ops = append(ops, domain.Operation{
			ID:              "write_postgres_conf",
			Kind:            domain.OpPostgresConfigWrite,
			Category:        domain.CategoryPostgres,
			Action:          action,
			Summary:         state.Host.PostgresConfigState.Path,
			RequiresRestart: needsRestart,
			RequiresReload:  needsReload && !needsRestart,
			PostgresConfig: &domain.PostgresConfigOperation{
				Path:         state.Host.PostgresConfigState.Path,
				Content:      expectedPgConf,
				Owner:        "root",
				Group:        "postgres",
				Permissions:  "0640",
				MustNotExist: mustNotExist,
				ExpectedHash: expectedHash,
				Before: domain.FileState{
					Exists:      state.Host.PostgresConfigState.Exists,
					SHA256:      state.Host.PostgresConfigState.Hash,
					Owner:       state.Host.PostgresConfigState.Owner,
					Group:       state.Host.PostgresConfigState.Group,
					Permissions: state.Host.PostgresConfigState.Permissions,
				},
				Settings:        settings,
				RequiresRestart: needsRestart,
				RequiresReload:  needsReload && !needsRestart,
			},
		})
	}

	// 10. Managed Config File (/etc/pgbackrest/conf.d/pgsafe.conf) - root:postgres 0640, NEVER secrets
	expectedContent := GeneratePgBackRestConf(cfg, pg)
	configNeedsWrite := !state.Host.ConfigState.ManagedFileExists ||
		strings.TrimSpace(state.Host.ConfigState.ManagedContent) != strings.TrimSpace(expectedContent) ||
		state.Host.ConfigState.Permissions != "0640" ||
		state.Host.ConfigState.Owner != "root" ||
		state.Host.ConfigState.Group != "postgres"

	if configNeedsWrite {
		action := domain.ActionAdd
		mustNotExist := true
		expectedHash := ""
		if state.Host.ConfigState.ManagedFileExists {
			action = domain.ActionModify
			mustNotExist = false
			expectedHash = state.Host.ConfigState.ManagedHash
		}

		ops = append(ops, domain.Operation{
			ID:       "write_pgbackrest_conf",
			Kind:     domain.OpFileWrite,
			Category: domain.CategoryFiles,
			Action:   action,
			Summary:  domain.ManagedConfFilePath,
			File: &domain.FileOperation{
				Path:         domain.ManagedConfFilePath,
				Content:      expectedContent,
				Owner:        "root",
				Group:        "postgres",
				Permissions:  "0640",
				ExpectedHash: expectedHash,
				MustNotExist: mustNotExist,
				Before: domain.FileState{
					Exists:      state.Host.ConfigState.ManagedFileExists,
					SHA256:      state.Host.ConfigState.ManagedHash,
					Owner:       state.Host.ConfigState.Owner,
					Group:       state.Host.ConfigState.Group,
					Permissions: state.Host.ConfigState.Permissions,
				},
			},
		})
	}

	// 11. Managed Secret Lifecycle (/etc/pgbackrest/conf.d/pgsafe-secrets.conf) - root:postgres 0640
	if cfg.Repository.Type == domain.RepoTypeS3 && cfg.Repository.S3Auth == domain.S3AuthShared {
		// Strict invariant check: must have exactly 2 bindings targeting repo1-s3-key and repo1-s3-key-secret
		var hasKey, hasSec bool
		for _, b := range state.Host.SecretSource.Bindings {
			if b.TargetKey == "repo1-s3-key" {
				hasKey = true
			}
			if b.TargetKey == "repo1-s3-key-secret" {
				hasSec = true
			}
		}
		if len(state.Host.SecretSource.Bindings) != 2 || !hasKey || !hasSec {
			return changes, &domain.OpError{
				Code:    "secret_bindings_invalid",
				Message: "invalid secret bindings: expected exactly 2 bindings targeting repo1-s3-key and repo1-s3-key-secret",
			}
		}

		secretsMatch := state.Host.SecretConfigState.Exists &&
			state.Host.SecretConfigState.Permissions == "0640" &&
			state.Host.SecretConfigState.Owner == "root" &&
			state.Host.SecretConfigState.Group == "postgres" &&
			state.Host.SecretSource.ExistingContentMatches

		if !secretsMatch {
			action := domain.ActionAdd
			mustNotExist := true
			expectedHash := ""
			if state.Host.SecretConfigState.Exists {
				action = domain.ActionModify
				mustNotExist = false
				expectedHash = state.Host.SecretConfigState.Hash
			}

			var bindings []domain.SecretBinding
			for _, b := range state.Host.SecretSource.Bindings {
				bindings = append(bindings, domain.SecretBinding{
					SourceEnv:         b.SourceEnv,
					TargetKey:         b.TargetKey,
					SourceFingerprint: b.SourceFingerprint,
				})
			}

			ops = append(ops, domain.Operation{
				ID:       "materialize_pgsafe_secrets",
				Kind:     domain.OpSecretMaterialize,
				Category: domain.CategorySecrets,
				Action:   action,
				Summary:  domain.ManagedSecretsFilePath,
				SecretMaterialize: &domain.SecretMaterializeOperation{
					Path:         domain.ManagedSecretsFilePath,
					Owner:        "root",
					Group:        "postgres",
					Permissions:  "0640",
					MustNotExist: mustNotExist,
					ExpectedHash: expectedHash,
					Before: domain.FileState{
						Exists:      state.Host.SecretConfigState.Exists,
						SHA256:      state.Host.SecretConfigState.Hash,
						Owner:       state.Host.SecretConfigState.Owner,
						Group:       state.Host.SecretConfigState.Group,
						Permissions: state.Host.SecretConfigState.Permissions,
					},
					Bindings:     bindings,
				},
			})
		}
	} else if state.Host.SecretConfigState.Exists {
		// When switching away from shared S3 auth -> remove obsolete secrets file
		ops = append(ops, domain.Operation{
			ID:       "remove_pgsafe_secrets",
			Kind:     domain.OpSecretRemove,
			Category: domain.CategorySecrets,
			Action:   domain.ActionRemove,
			Summary:  domain.ManagedSecretsFilePath,
			SecretRemove: &domain.SecretRemoveOperation{
				Path:         domain.ManagedSecretsFilePath,
				ExpectedHash: state.Host.SecretConfigState.Hash,
				Before: domain.FileState{
					Exists:      state.Host.SecretConfigState.Exists,
					SHA256:      state.Host.SecretConfigState.Hash,
					Owner:       state.Host.SecretConfigState.Owner,
					Group:       state.Host.SecretConfigState.Group,
					Permissions: state.Host.SecretConfigState.Permissions,
				},
			},
		})
	}

	// 12. Stanza creation
	pgbr := state.Recovery.PgBackRest
	if !pgbr.Configured || pgbr.MatchStatus != domain.StanzaMatchMatched || pgbr.Stanza != cfg.Stanza {
		ops = append(ops, domain.Operation{
			ID:       "create_stanza",
			Kind:     domain.OpStanzaCreate,
			Category: domain.CategoryRepository,
			Action:   domain.ActionAdd,
			Summary:  fmt.Sprintf("create stanza %q", cfg.Stanza),
			Stanza: &domain.StanzaOperation{
				Stanza:                 cfg.Stanza,
				TargetSystemIdentifier: pg.SystemIdentifier,
			},
		})
	}

	// 13. Scheduling (full.service, full.timer, diff.service, diff.timer)
	fullSvcContent := GenerateBackupServiceContent(cfg.Stanza, "full")
	fullTmrContent := GenerateBackupTimerContent(cfg.Stanza, "full", cfg.Schedule.FullOnCalendar)
	diffSvcContent := GenerateBackupServiceContent(cfg.Stanza, "diff")
	diffTmrContent := GenerateBackupTimerContent(cfg.Stanza, "diff", cfg.Schedule.DiffOnCalendar)

	sysd := state.Host.SystemdState
	var unitWritten bool

	// full service
	if unitNeedsWrite(sysd.FullService, fullSvcContent) {
		unitWritten = true
		ops = append(ops, domain.Operation{
			ID:       "create_full_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Summary:  "pgsafe-backup-full.service",
			Systemd: &domain.SystemdOperation{
				UnitName:     "pgsafe-backup-full.service",
				UnitType:     "service",
				Content:      fullSvcContent,
				MustNotExist: !sysd.FullService.Exists,
				ExpectedHash: sysd.FullService.Hash,
				Before:       unitBeforeState(sysd.FullService),
			},
		})
	}

	// full timer
	var fullTimerNeedsEnable bool
	if unitNeedsWrite(sysd.FullTimer, fullTmrContent) {
		unitWritten = true
		fullTimerNeedsEnable = true
		ops = append(ops, domain.Operation{
			ID:       "create_full_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Summary:  fmt.Sprintf("pgsafe-backup-full.timer (%s)", cfg.Schedule.FullOnCalendar),
			Systemd: &domain.SystemdOperation{
				UnitName:     "pgsafe-backup-full.timer",
				UnitType:     "timer",
				Content:      fullTmrContent,
				OnCalendar:   cfg.Schedule.FullOnCalendar,
				MustNotExist: !sysd.FullTimer.Exists,
				ExpectedHash: sysd.FullTimer.Hash,
				Before:       unitBeforeState(sysd.FullTimer),
			},
		})
	} else if !sysd.FullTimer.Enabled || !sysd.FullTimer.Active {
		fullTimerNeedsEnable = true
	}

	// diff service
	if unitNeedsWrite(sysd.DiffService, diffSvcContent) {
		unitWritten = true
		ops = append(ops, domain.Operation{
			ID:       "create_diff_service",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Summary:  "pgsafe-backup-diff.service",
			Systemd: &domain.SystemdOperation{
				UnitName:     "pgsafe-backup-diff.service",
				UnitType:     "service",
				Content:      diffSvcContent,
				MustNotExist: !sysd.DiffService.Exists,
				ExpectedHash: sysd.DiffService.Hash,
				Before:       unitBeforeState(sysd.DiffService),
			},
		})
	}

	// diff timer
	var diffTimerNeedsEnable bool
	if unitNeedsWrite(sysd.DiffTimer, diffTmrContent) {
		unitWritten = true
		diffTimerNeedsEnable = true
		ops = append(ops, domain.Operation{
			ID:       "create_diff_timer",
			Kind:     domain.OpSystemdUnitWrite,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionAdd,
			Summary:  fmt.Sprintf("pgsafe-backup-diff.timer (%s)", cfg.Schedule.DiffOnCalendar),
			Systemd: &domain.SystemdOperation{
				UnitName:     "pgsafe-backup-diff.timer",
				UnitType:     "timer",
				Content:      diffTmrContent,
				OnCalendar:   cfg.Schedule.DiffOnCalendar,
				MustNotExist: !sysd.DiffTimer.Exists,
				ExpectedHash: sysd.DiffTimer.Hash,
				Before:       unitBeforeState(sysd.DiffTimer),
			},
		})
	} else if !sysd.DiffTimer.Enabled || !sysd.DiffTimer.Active {
		diffTimerNeedsEnable = true
	}

	if unitWritten {
		ops = append(ops, domain.Operation{
			ID:       "reload_systemd_daemon",
			Kind:     domain.OpSystemdDaemonReload,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
			Summary:  "systemd daemon-reload",
		})
	}

	if fullTimerNeedsEnable {
		ops = append(ops, domain.Operation{
			ID:       "enable_start_full_timer",
			Kind:     domain.OpSystemdUnitEnableStart,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
			Summary:  "enable and start pgsafe-backup-full.timer",
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-full.timer",
				UnitType: "timer",
			},
		})
	}

	if diffTimerNeedsEnable {
		ops = append(ops, domain.Operation{
			ID:       "enable_start_diff_timer",
			Kind:     domain.OpSystemdUnitEnableStart,
			Category: domain.CategoryScheduling,
			Action:   domain.ActionModify,
			Summary:  "enable and start pgsafe-backup-diff.timer",
			Systemd: &domain.SystemdOperation{
				UnitName: "pgsafe-backup-diff.timer",
				UnitType: "timer",
			},
		})
	}

	// 14. Service Restart vs Reload
	if needsRestart {
		changes.RequiresRestart = true
		ops = append(ops, domain.Operation{
			ID:              "restart_postgresql",
			Kind:            domain.OpServiceRestart,
			Category:        domain.CategoryService,
			Action:          domain.ActionModify,
			Summary:         fmt.Sprintf("PostgreSQL %d/%s restart required", pg.MajorVersion, pg.ClusterName),
			RequiresRestart: true,
			Service: &domain.ServiceOperation{
				ServiceName: pg.ServiceUnit,
				ClusterName: fmt.Sprintf("%d/%s", pg.MajorVersion, pg.ClusterName),
				Action:      "restart",
			},
		})
	} else if needsReload {
		changes.RequiresReload = true
		ops = append(ops, domain.Operation{
			ID:             "reload_postgresql",
			Kind:           domain.OpServiceReload,
			Category:       domain.CategoryService,
			Action:         domain.ActionModify,
			Summary:        fmt.Sprintf("PostgreSQL %d/%s configuration reload required", pg.MajorVersion, pg.ClusterName),
			RequiresReload: true,
			Service: &domain.ServiceOperation{
				ServiceName: pg.ServiceUnit,
				ClusterName: fmt.Sprintf("%d/%s", pg.MajorVersion, pg.ClusterName),
				Action:      "reload",
			},
		})
	}

	changes.Operations = ops
	changes.PostgresPostcondition = &domain.PostgresPostcondition{
		ConfigPath: expectedPgConfPath,
		Stanza:     cfg.Stanza,
		Settings: []domain.ExpectedSetting{
			{Name: "wal_level", Value: "replica"},
			{Name: "archive_mode", Value: "on"},
			{Name: "archive_command", Value: GenerateArchiveCommand(cfg.Stanza)},
		},
	}

	var s3Post *domain.S3Postcondition
	if cfg.Repository.Type == domain.RepoTypeS3 {
		var keyFP, secFP string
		for _, b := range state.Host.SecretSource.Bindings {
			if b.TargetKey == "repo1-s3-key" {
				keyFP = b.SourceFingerprint
			}
			if b.TargetKey == "repo1-s3-key-secret" {
				secFP = b.SourceFingerprint
			}
		}
		s3Post = &domain.S3Postcondition{
			Bucket:            cfg.Repository.Bucket,
			Region:            cfg.Repository.Region,
			Endpoint:          cfg.Repository.Endpoint,
			Prefix:            cfg.Repository.Prefix,
			Auth:              cfg.Repository.S3Auth,
			KeyFingerprint:    keyFP,
			SecretFingerprint: secFP,
		}
	}

	changes.RepositoryPostcondition = &domain.RepositoryPostcondition{
		Stanza:        cfg.Stanza,
		Type:          cfg.Repository.Type,
		PosixPath:     cfg.Repository.PosixPath,
		S3:            s3Post,
		RetentionFull: cfg.RetentionFull,
		RetentionDiff: cfg.RetentionDiff,
	}

	changes.SchedulePostcondition = &domain.SchedulePostcondition{
		Stanza:         cfg.Stanza,
		FullOnCalendar: cfg.Schedule.FullOnCalendar,
		DiffOnCalendar: cfg.Schedule.DiffOnCalendar,
	}
	return changes, nil
}

func checkUnitInspection(sysd domain.SystemdState) error {
	units := []domain.UnitState{sysd.FullService, sysd.FullTimer, sysd.DiffService, sysd.DiffTimer}
	for _, u := range units {
		if u.InspectionError != "" {
			return &domain.OpError{
				Code:    "systemd_inspection_failed",
				Message: fmt.Sprintf("cannot plan: %s", u.InspectionError),
			}
		}
	}
	return nil
}

func GenerateArchiveCommand(stanza string) string {
	if stanza == "" {
		stanza = "main"
	}
	return fmt.Sprintf("pgbackrest --stanza=%s archive-push %%p", stanza)
}

func GeneratePostgresConf(stanza string) string {
	return fmt.Sprintf(`# Managed by pgsafe. Do not edit.
wal_level = 'replica'
archive_mode = 'on'
archive_command = '%s'
`, GenerateArchiveCommand(stanza))
}

func GeneratePgBackRestConf(cfg domain.DesiredConfig, pg domain.PostgresFacts) string {
	var buf bytes.Buffer
	buf.WriteString("[global]\n")
	switch cfg.Repository.Type {
	case domain.RepoTypeS3:
		buf.WriteString("repo1-type=s3\n")
		fmt.Fprintf(&buf, "repo1-s3-bucket=%s\n", cfg.Repository.Bucket)
		if cfg.Repository.Region != "" {
			fmt.Fprintf(&buf, "repo1-s3-region=%s\n", cfg.Repository.Region)
		}
		if cfg.Repository.Endpoint != "" {
			fmt.Fprintf(&buf, "repo1-s3-endpoint=%s\n", cfg.Repository.Endpoint)
		}
		if cfg.Repository.Prefix != "" {
			fmt.Fprintf(&buf, "repo1-path=/%s\n", strings.TrimPrefix(cfg.Repository.Prefix, "/"))
		}

		switch cfg.Repository.S3Auth {
		case domain.S3AuthAuto:
			buf.WriteString("repo1-s3-key-type=auto\n")
		case domain.S3AuthShared:
			buf.WriteString("repo1-s3-key-type=shared\n")
		}
	case domain.RepoTypePosix:
		buf.WriteString("repo1-type=posix\n")
		fmt.Fprintf(&buf, "repo1-path=%s\n", cfg.Repository.PosixPath)
	}

	retFull := cfg.RetentionFull
	if retFull == 0 {
		retFull = 2
	}
	retDiff := cfg.RetentionDiff
	if retDiff == 0 {
		retDiff = 7
	}
	fmt.Fprintf(&buf, "repo1-retention-full=%d\n", retFull)
	fmt.Fprintf(&buf, "repo1-retention-diff=%d\n", retDiff)
	buf.WriteString("process-max=2\n\n")

	stanza := cfg.Stanza
	if stanza == "" {
		stanza = pg.ClusterName
	}
	if stanza == "" {
		stanza = "main"
	}
	fmt.Fprintf(&buf, "[%s]\n", stanza)
	if pg.DataDirectory != "" {
		fmt.Fprintf(&buf, "pg1-path=%s\n", pg.DataDirectory)
	}
	if pg.Port > 0 {
		fmt.Fprintf(&buf, "pg1-port=%d\n", pg.Port)
	}
	if pg.SocketDirectory != "" {
		fmt.Fprintf(&buf, "pg1-socket-path=%s\n", pg.SocketDirectory)
	}
	clusterUser := pg.ClusterUser
	if clusterUser == "" {
		clusterUser = "postgres"
	}
	fmt.Fprintf(&buf, "pg1-user=%s\n", clusterUser)

	return buf.String()
}

func GenerateBackupServiceContent(stanza string, backupType string) string {
	return fmt.Sprintf(`[Unit]
Description=pgsafe %s backup for %s
After=network.target

[Service]
Type=oneshot
User=postgres
ExecStart=/usr/bin/pgbackrest --stanza=%s --type=%s backup
`, backupType, stanza, stanza, backupType)
}

func GenerateBackupTimerContent(stanza string, backupType string, onCalendar string) string {
	return fmt.Sprintf(`[Unit]
Description=pgsafe %s backup timer for %s

[Timer]
OnCalendar=%s
Persistent=true

[Install]
WantedBy=timers.target
`, backupType, stanza, onCalendar)
}

func GeneratePgBackRestConfFromPostcondition(repo *domain.RepositoryPostcondition, target domain.ClusterIdentifier) string {
	if repo == nil {
		return ""
	}
	cfg := domain.DesiredConfig{
		Stanza: repo.Stanza,
		Repository: domain.RepositoryConfig{
			Type:      repo.Type,
			PosixPath: repo.PosixPath,
		},
		RetentionFull: repo.RetentionFull,
		RetentionDiff: repo.RetentionDiff,
	}
	if repo.S3 != nil {
		cfg.Repository.Bucket = repo.S3.Bucket
		cfg.Repository.Region = repo.S3.Region
		cfg.Repository.Endpoint = repo.S3.Endpoint
		cfg.Repository.Prefix = repo.S3.Prefix
		cfg.Repository.S3Auth = repo.S3.Auth
	}
	pg := domain.PostgresFacts{
		ClusterName:     target.ClusterName,
		DataDirectory:   target.DataDirectory,
		Port:            target.Port,
		SocketDirectory: target.SocketDirectory,
		ClusterUser:     target.ClusterUser,
	}
	return GeneratePgBackRestConf(cfg, pg)
}

func unitBeforeState(u domain.UnitState) domain.FileState {
	if !u.Exists {
		return domain.FileState{Exists: false}
	}
	return domain.FileState{
		Exists:      true,
		SHA256:      u.Hash,
		Owner:       u.Owner,
		Group:       u.Group,
		Permissions: u.Permissions,
	}
}

func unitNeedsWrite(u domain.UnitState, expectedContent string) bool {
	if !u.Exists {
		return true
	}
	if strings.TrimSpace(u.Content) != strings.TrimSpace(expectedContent) {
		return true
	}
	if u.Permissions != "" && u.Permissions != "0644" {
		return true
	}
	if u.Owner != "" && u.Owner != "root" {
		return true
	}
	if u.Group != "" && u.Group != "root" {
		return true
	}
	return false
}


