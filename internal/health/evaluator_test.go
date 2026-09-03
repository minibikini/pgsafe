package health_test

import (
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/health"
)

func boolPtr(b bool) *bool {
	return &b
}

func timePtr(t time.Time) *time.Time {
	return &t
}

func TestEvaluator(t *testing.T) {
	fixedNow := time.Date(2026, 8, 30, 4, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		facts          domain.Facts
		expectedStatus domain.RecoveryStatus
		expectedFails  []string
		expectedWarns  []string
	}{
		{
			name: "Postgres down -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running: false,
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"postgres.running", "pgbackrest.installed", "pgbackrest.backup_exists"},
		},
		{
			name: "Postgres running but uninspectable -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:         true,
					Inspectable:     false,
					InspectionError: "connection refused",
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"postgres.inspectable", "pgbackrest.installed", "pgbackrest.backup_exists"},
		},
		{
			name: "Postgres version unsupported (14) -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "14.10",
					MajorVersion:     14,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-10 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"postgres.version"},
		},
		{
			name: "pgBackRest stanza system-id mismatch -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       false,
					MatchStatus:      domain.StanzaMatchMismatch,
					Stanza:           "",
					SystemIdentifier: "9999999999",
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"pgbackrest.configured", "pgbackrest.backup_exists"},
		},
		{
			name: "pgBackRest stanza ambiguous -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:       "replica",
					ArchiveMode: "on",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:   true,
					Version:     "2.50",
					Configured:  false,
					MatchStatus: domain.StanzaMatchAmbiguous,
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"pgbackrest.configured", "pgbackrest.backup_exists"},
		},
		{
			name: "pgBackRest inspection error -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:       true,
					InspectionError: "permission denied executing pgbackrest info",
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"pgbackrest.configured", "pgbackrest.backup_exists"},
		},
		{
			name: "Postgres up, no backup -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "16.2",
					MajorVersion:     16,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-10 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups:          []domain.BackupFacts{},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"pgbackrest.backup_exists"},
		},
		{
			name: "Backup exists, no WAL archive (archive_mode off) -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.0",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "off",
					ArchiveCommand: "",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"wal.archive_mode", "wal.archive_command"},
		},
		{
			name: "Repository inaccessible -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "17.2",
					MajorVersion:     17,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(false),
					Backups:          []domain.BackupFacts{},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"pgbackrest.repository"},
		},
		{
			name: "Backup + WAL, no drill -> DEGRADED",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: nil,
				},
			},
			expectedStatus: domain.RecoveryDegraded,
		},
		{
			name: "Backup + WAL + fresh successful drill -> SAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "1111111111",
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoverySafe,
		},
		{
			name: "Foreign system_identifier in drill evidence -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "9999999999", // foreign!
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"recovery.drill_identity"},
		},
		{
			name: "Missing system_identifier in drill evidence -> DEGRADED (never SAFE)",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "", // missing!
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryDegraded,
			expectedWarns:  []string{"recovery.drill_identity"},
		},
		{
			name: "Missing backup_label in drill evidence -> DEGRADED (never SAFE)",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "1111111111",
						BackupLabel:      "", // missing!
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryDegraded,
			expectedWarns:  []string{"recovery.drill_backup"},
		},
		{
			name: "Malformed/corrupt drill state (InspectionError) -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					InspectionError: "corrupt drill state JSON",
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"recovery.drill_evidence"},
		},
		{
			name: "Verified backup removed from repository -> DEGRADED (never SAFE)",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-999999F", // different backup
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "1111111111",
						BackupLabel:      "20260830-000000F", // no longer in backups
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryDegraded,
			expectedWarns:  []string{"recovery.drill_backup"},
		},
		{
			name: "P1-3: Empty repository with drill evidence -> recovery.drill_backup is WARN",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Configured:       true,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					MatchStatus:      domain.StanzaMatchMatched,
					RepositoryOK:     boolPtr(true),
					Backups:          []domain.BackupFacts{}, // EMPTY!
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "1111111111",
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe, // pgbackrest.backup_exists fails because 0 backups
			expectedFails:  []string{"pgbackrest.backup_exists"},
			expectedWarns:  []string{"recovery.drill_backup"},
		},
		{
			name: "Drill evidence schema_version=0 -> never SAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    0, // Invalid!
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "1111111111",
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"recovery.drill_evidence"},
		},
		{
			name: "Drill evidence tool_version empty -> never SAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       45,
						SystemIdentifier: "1111111111",
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "", // Empty!
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"recovery.drill_evidence"},
		},
		{
			name: "Drill evidence RTO=0 -> never SAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds:       0, // Zero!
						SystemIdentifier: "1111111111",
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"recovery.drill_evidence"},
		},
		{
			name: "Drill evidence future finished_at -> never SAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					Version:          "18.2",
					MajorVersion:     18,
					SystemIdentifier: "1111111111",
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Version:          "2.50",
					Configured:       true,
					MatchStatus:      domain.StanzaMatchMatched,
					Stanza:           "main",
					SystemIdentifier: "1111111111",
					RepositoryOK:     boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260830-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-4 * time.Hour),
							StoppedAt: fixedNow.Add(-3 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						SchemaVersion:    1,
						Status:           "success",
						FinishedAt:       fixedNow.Add(1 * time.Hour), // Future!
						RTOSeconds:       10,
						SystemIdentifier: "1111111111",
						BackupLabel:      "20260830-000000F",
						ToolVersion:      "0.1.0",
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"recovery.drill_evidence"},
		},
	}

	evaluator := health.DefaultEvaluator{
		Now: func() time.Time {
			return fixedNow
		},
		ToolVersion: "0.1.0",
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := evaluator.Evaluate(tt.facts)
			if report.Status != tt.expectedStatus {
				t.Fatalf("expected status %s, got %s", tt.expectedStatus, report.Status)
			}

			failedMap := make(map[string]bool)
			warnMap := make(map[string]bool)
			for _, check := range report.Checks {
				if check.Status == domain.CheckFail {
					failedMap[check.ID] = true
				}
				if check.Status == domain.CheckWarn {
					warnMap[check.ID] = true
				}
			}

			for _, expectedFail := range tt.expectedFails {
				if !failedMap[expectedFail] {
					t.Errorf("expected check %s to fail, but it did not", expectedFail)
				}
			}

			for _, expectedWarn := range tt.expectedWarns {
				if !warnMap[expectedWarn] {
					t.Errorf("expected check %s to warn, but it did not", expectedWarn)
				}
			}
		})
	}
}
