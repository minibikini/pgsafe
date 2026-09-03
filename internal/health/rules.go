package health

import (
	"fmt"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
)

func evaluatePostgresRunning(facts domain.Facts) domain.CheckResult {
	if !facts.Postgres.Running {
		return domain.CheckResult{
			ID:       "postgres.running",
			Status:   domain.CheckFail,
			Summary:  "PostgreSQL is not running",
			Actual:   false,
			Expected: true,
		}
	}
	return domain.CheckResult{
		ID:       "postgres.running",
		Status:   domain.CheckPass,
		Summary:  "PostgreSQL running",
		Actual:   true,
		Expected: true,
	}
}

func evaluatePostgresInspectable(facts domain.Facts) *domain.CheckResult {
	if !facts.Postgres.Running {
		return nil
	}
	if !facts.Postgres.Inspectable || facts.Postgres.InspectionError != "" {
		summary := "PostgreSQL cannot be inspected"
		if facts.Postgres.InspectionError != "" {
			summary = fmt.Sprintf("PostgreSQL cannot be inspected: %s", facts.Postgres.InspectionError)
		}
		return &domain.CheckResult{
			ID:       "postgres.inspectable",
			Status:   domain.CheckFail,
			Summary:  summary,
			Actual:   false,
			Expected: true,
		}
	}
	return &domain.CheckResult{
		ID:       "postgres.inspectable",
		Status:   domain.CheckPass,
		Summary:  "PostgreSQL inspectable",
		Actual:   true,
		Expected: true,
	}
}

func evaluatePostgresVersion(facts domain.Facts) *domain.CheckResult {
	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		return nil
	}
	if facts.Postgres.MajorVersion >= 15 && facts.Postgres.MajorVersion <= 18 {
		return &domain.CheckResult{
			ID:       "postgres.version",
			Status:   domain.CheckPass,
			Summary:  "PostgreSQL version supported",
			Actual:   facts.Postgres.Version,
			Expected: "15-18",
		}
	}
	return &domain.CheckResult{
		ID:       "postgres.version",
		Status:   domain.CheckFail,
		Summary:  fmt.Sprintf("PostgreSQL major version %d is not supported (supported: 15-18)", facts.Postgres.MajorVersion),
		Actual:   facts.Postgres.MajorVersion,
		Expected: "15-18",
	}
}

func evaluateWALLevel(facts domain.Facts) *domain.CheckResult {
	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		return nil
	}
	if facts.WAL.Level == "replica" || facts.WAL.Level == "logical" {
		return &domain.CheckResult{
			ID:       "postgres.wal_level",
			Status:   domain.CheckPass,
			Summary:  fmt.Sprintf("wal_level = %s", facts.WAL.Level),
			Actual:   facts.WAL.Level,
			Expected: "replica or logical",
		}
	}
	return &domain.CheckResult{
		ID:       "postgres.wal_level",
		Status:   domain.CheckFail,
		Summary:  fmt.Sprintf("wal_level = %s (expected replica or logical)", facts.WAL.Level),
		Actual:   facts.WAL.Level,
		Expected: "replica or logical",
	}
}

func evaluateArchiveMode(facts domain.Facts) *domain.CheckResult {
	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		return nil
	}
	if facts.WAL.ArchiveMode == "on" || facts.WAL.ArchiveMode == "always" {
		return &domain.CheckResult{
			ID:       "wal.archive_mode",
			Status:   domain.CheckPass,
			Summary:  fmt.Sprintf("archive_mode = %s", facts.WAL.ArchiveMode),
			Actual:   facts.WAL.ArchiveMode,
			Expected: "on",
		}
	}
	return &domain.CheckResult{
		ID:       "wal.archive_mode",
		Status:   domain.CheckFail,
		Summary:  "archive_mode = off",
		Actual:   facts.WAL.ArchiveMode,
		Expected: "on",
	}
}

func evaluateArchiveCommand(facts domain.Facts) *domain.CheckResult {
	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		return nil
	}
	if facts.WAL.ArchiveMode != "on" && facts.WAL.ArchiveMode != "always" {
		return &domain.CheckResult{
			ID:      "wal.archive_command",
			Status:  domain.CheckFail,
			Summary: "WAL archiving unavailable",
		}
	}
	if facts.WAL.ArchiveCommand != "" && facts.WAL.ArchiveCommand != "(disabled)" {
		return &domain.CheckResult{
			ID:       "wal.archive_command",
			Status:   domain.CheckPass,
			Summary:  "archive_command configured",
			Actual:   facts.WAL.ArchiveCommand,
			Expected: "non-empty command",
		}
	}
	return &domain.CheckResult{
		ID:       "wal.archive_command",
		Status:   domain.CheckFail,
		Summary:  "archive_command is empty",
		Actual:   "",
		Expected: "non-empty command",
	}
}

func evaluateLastArchived(facts domain.Facts) *domain.CheckResult {
	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		return nil
	}
	if facts.WAL.LastArchivedAt != nil {
		return &domain.CheckResult{
			ID:      "wal.last_archived",
			Status:  domain.CheckPass,
			Summary: fmt.Sprintf("Last WAL archived at %s", facts.WAL.LastArchivedAt.Format(time.RFC3339)),
			Actual:  facts.WAL.LastArchivedAt.Format(time.RFC3339),
		}
	}
	if facts.WAL.ArchiveMode == "on" || facts.WAL.ArchiveMode == "always" {
		return &domain.CheckResult{
			ID:      "wal.last_archived",
			Status:  domain.CheckWarn,
			Summary: "No WAL files have been archived yet",
		}
	}
	return nil
}

func evaluatePgBackRestInstalled(facts domain.Facts) domain.CheckResult {
	if facts.PgBackRest.Installed {
		return domain.CheckResult{
			ID:      "pgbackrest.installed",
			Status:  domain.CheckPass,
			Summary: "pgBackRest installed",
			Actual:  facts.PgBackRest.Version,
		}
	}
	return domain.CheckResult{
		ID:       "pgbackrest.installed",
		Status:   domain.CheckFail,
		Summary:  "pgBackRest not installed",
		Actual:   false,
		Expected: true,
	}
}

func evaluatePgBackRestConfigured(facts domain.Facts) *domain.CheckResult {
	if !facts.PgBackRest.Installed {
		return nil
	}
	if facts.PgBackRest.InspectionError != "" {
		return &domain.CheckResult{
			ID:       "pgbackrest.configured",
			Status:   domain.CheckFail,
			Summary:  fmt.Sprintf("pgBackRest inspection failed: %s", facts.PgBackRest.InspectionError),
			Actual:   false,
			Expected: true,
		}
	}
	if facts.PgBackRest.MatchStatus == domain.StanzaMatchAmbiguous {
		return &domain.CheckResult{
			ID:       "pgbackrest.configured",
			Status:   domain.CheckFail,
			Summary:  "Multiple pgBackRest stanzas match cluster system_identifier (ambiguous)",
			Actual:   "ambiguous",
			Expected: "exactly 1 matching stanza",
		}
	}
	if facts.PgBackRest.MatchStatus == domain.StanzaMatchMismatch {
		return &domain.CheckResult{
			ID:       "pgbackrest.configured",
			Status:   domain.CheckFail,
			Summary:  "pgBackRest stanza system_identifier does not match active PostgreSQL cluster (mismatch)",
			Actual:   "mismatch",
			Expected: "matching system_identifier",
		}
	}
	if facts.PgBackRest.Configured {
		summary := "pgBackRest configured"
		if facts.PgBackRest.Stanza != "" {
			summary = fmt.Sprintf("pgBackRest stanza '%s' configured", facts.PgBackRest.Stanza)
		}
		return &domain.CheckResult{
			ID:       "pgbackrest.configured",
			Status:   domain.CheckPass,
			Summary:  summary,
			Actual:   facts.PgBackRest.Stanza,
			Expected: "configured stanza",
		}
	}
	return &domain.CheckResult{
		ID:       "pgbackrest.configured",
		Status:   domain.CheckFail,
		Summary:  "pgBackRest is not configured for this cluster",
		Actual:   false,
		Expected: true,
	}
}

func evaluatePgBackRestRepository(facts domain.Facts) *domain.CheckResult {
	if !facts.PgBackRest.Installed || !facts.PgBackRest.Configured {
		return nil
	}
	if facts.PgBackRest.RepositoryOK != nil && *facts.PgBackRest.RepositoryOK {
		return &domain.CheckResult{
			ID:       "pgbackrest.repository",
			Status:   domain.CheckPass,
			Summary:  "pgBackRest repository accessible",
			Actual:   true,
			Expected: true,
		}
	}
	return &domain.CheckResult{
		ID:       "pgbackrest.repository",
		Status:   domain.CheckFail,
		Summary:  "pgBackRest repository unreachable or invalid",
		Actual:   false,
		Expected: true,
	}
}

func evaluatePgBackRestBackups(facts domain.Facts, now time.Time) []domain.CheckResult {
	if !facts.PgBackRest.Installed || !facts.PgBackRest.Configured {
		return []domain.CheckResult{
			{
				ID:       "pgbackrest.backup_exists",
				Status:   domain.CheckFail,
				Summary:  "No recoverable backup found",
				Actual:   0,
				Expected: ">= 1",
			},
		}
	}
	if facts.PgBackRest.RepositoryOK != nil && !*facts.PgBackRest.RepositoryOK {
		return []domain.CheckResult{
			{
				ID:       "pgbackrest.backup_exists",
				Status:   domain.CheckFail,
				Summary:  "No recoverable backup found",
				Actual:   0,
				Expected: ">= 1",
			},
		}
	}

	if len(facts.PgBackRest.Backups) == 0 {
		return []domain.CheckResult{
			{
				ID:       "pgbackrest.backup_exists",
				Status:   domain.CheckFail,
				Summary:  "No recoverable backup found",
				Actual:   0,
				Expected: ">= 1",
			},
		}
	}

	results := []domain.CheckResult{
		{
			ID:       "pgbackrest.backup_exists",
			Status:   domain.CheckPass,
			Summary:  fmt.Sprintf("Found %d recoverable backup(s)", len(facts.PgBackRest.Backups)),
			Actual:   len(facts.PgBackRest.Backups),
			Expected: ">= 1",
		},
	}

	// Find latest backup using deterministic selector
	latest := domain.FindLatestBackup(facts.PgBackRest.Backups)
	if latest == nil {
		return results
	}

	age := now.Sub(latest.StoppedAt)
	if age > 7*24*time.Hour {
		results = append(results, domain.CheckResult{
			ID:      "pgbackrest.latest_backup",
			Status:  domain.CheckWarn,
			Summary: fmt.Sprintf("Latest backup is %d days old: %s (%s)", int(age.Hours()/24), latest.Label, latest.Type),
			Actual:  latest.StoppedAt.Format(time.RFC3339),
		})
	} else {
		results = append(results, domain.CheckResult{
			ID:      "pgbackrest.latest_backup",
			Status:  domain.CheckPass,
			Summary: fmt.Sprintf("Latest backup: %s (%s)", latest.Label, latest.Type),
			Actual:  latest.Label,
		})
	}

	return results
}

func evaluateRecoveryDrill(facts domain.Facts, now time.Time) []domain.CheckResult {
	if facts.Recovery.InspectionError != "" {
		return []domain.CheckResult{
			{
				ID:       "recovery.drill_evidence",
				Status:   domain.CheckFail,
				Summary:  fmt.Sprintf("Recovery drill evidence invalid: %s", facts.Recovery.InspectionError),
				Actual:   facts.Recovery.InspectionError,
				Expected: "valid drill state",
			},
		}
	}

	if facts.Recovery.LastDrill == nil {
		return []domain.CheckResult{
			{
				ID:      "recovery.drill_exists",
				Status:  domain.CheckSkip,
				Summary: "Recovery drill unavailable",
			},
		}
	}

	ld := facts.Recovery.LastDrill
	var results []domain.CheckResult

	// 0. Structural validity (schema, tool_version, rto, timestamp)
	if ld.SchemaVersion != 1 || ld.ToolVersion == "" || ld.RTOSeconds <= 0 || ld.FinishedAt.IsZero() || ld.FinishedAt.After(now.Add(2*time.Minute)) {
		results = append(results, domain.CheckResult{
			ID:       "recovery.drill_evidence",
			Status:   domain.CheckFail,
			Summary:  "Recovery drill evidence is structurally invalid or incomplete",
			Actual:   "invalid drill state",
			Expected: "valid drill state schema v1",
		})
	}

	// 1. Status
	if ld.Status != "success" {
		return []domain.CheckResult{
			{
				ID:       "recovery.drill_exists",
				Status:   domain.CheckFail,
				Summary:  fmt.Sprintf("Last recovery drill failed with status '%s'", ld.Status),
				Actual:   ld.Status,
				Expected: "success",
			},
		}
	}

	// 2. Identity binding
	if ld.SystemIdentifier == "" {
		results = append(results, domain.CheckResult{
			ID:       "recovery.drill_identity",
			Status:   domain.CheckWarn,
			Summary:  "Recovery drill evidence missing system_identifier (unverified cluster identity)",
			Actual:   "",
			Expected: facts.Postgres.SystemIdentifier,
		})
	} else if facts.Postgres.SystemIdentifier != "" && ld.SystemIdentifier != facts.Postgres.SystemIdentifier {
		results = append(results, domain.CheckResult{
			ID:       "recovery.drill_identity",
			Status:   domain.CheckFail,
			Summary:  fmt.Sprintf("Recovery drill cluster identity mismatch (%s != %s)", ld.SystemIdentifier, facts.Postgres.SystemIdentifier),
			Actual:   ld.SystemIdentifier,
			Expected: facts.Postgres.SystemIdentifier,
		})
	} else {
		results = append(results, domain.CheckResult{
			ID:       "recovery.drill_identity",
			Status:   domain.CheckPass,
			Summary:  fmt.Sprintf("Recovery drill cluster identity verified (%s)", ld.SystemIdentifier),
			Actual:   ld.SystemIdentifier,
			Expected: ld.SystemIdentifier,
		})
	}

	// 3. Backup binding and existence in repository
	if ld.BackupLabel == "" {
		results = append(results, domain.CheckResult{
			ID:       "recovery.drill_backup",
			Status:   domain.CheckWarn,
			Summary:  "Recovery drill evidence missing backup label",
			Actual:   "",
			Expected: "valid backup label",
		})
	} else {
		backupFound := false
		for _, b := range facts.PgBackRest.Backups {
			if b.Label == ld.BackupLabel {
				backupFound = true
				break
			}
		}
		if !backupFound {
			results = append(results, domain.CheckResult{
				ID:       "recovery.drill_backup",
				Status:   domain.CheckWarn,
				Summary:  fmt.Sprintf("Verified backup %s no longer exists in repository", ld.BackupLabel),
				Actual:   ld.BackupLabel,
				Expected: "existing backup in repository",
			})
		} else {
			results = append(results, domain.CheckResult{
				ID:       "recovery.drill_backup",
				Status:   domain.CheckPass,
				Summary:  fmt.Sprintf("Recovery drill verified backup exists: %s", ld.BackupLabel),
				Actual:   ld.BackupLabel,
				Expected: ld.BackupLabel,
			})
		}
	}

	// 4. Age
	age := now.Sub(ld.FinishedAt)
	if age > 30*24*time.Hour {
		results = append(results, domain.CheckResult{
			ID:      "recovery.drill_age",
			Status:  domain.CheckWarn,
			Summary: fmt.Sprintf("Last recovery drill is %d days old", int(age.Hours()/24)),
			Actual:  ld.FinishedAt.Format(time.RFC3339),
		})
	}

	results = append(results, domain.CheckResult{
		ID:      "recovery.drill_exists",
		Status:  domain.CheckPass,
		Summary: fmt.Sprintf("Recovery drill verified at %s", ld.FinishedAt.Format(time.RFC3339)),
		Actual:  ld.FinishedAt.Format(time.RFC3339),
	})

	return results
}
