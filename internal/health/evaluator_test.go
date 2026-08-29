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
					Running:     true,
					Inspectable: false,
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"postgres.inspectable", "pgbackrest.installed", "pgbackrest.backup_exists"},
		},
		{
			name: "Postgres version unsupported (14) -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:      true,
					Inspectable:  true,
					Version:      "14.10",
					MajorVersion: 14,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-10 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(true),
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
			name: "Postgres up, no backup -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:      true,
					Inspectable:  true,
					Version:      "16.2",
					MajorVersion: 16,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-10 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(true),
					Backups:      []domain.BackupFacts{},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"pgbackrest.backup_exists"},
		},
		{
			name: "Backup exists, no WAL archive (archive_mode off) -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:      true,
					Inspectable:  true,
					Version:      "18.0",
					MajorVersion: 18,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "off",
					ArchiveCommand: "",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(true),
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
					Running:      true,
					Inspectable:  true,
					Version:      "17.2",
					MajorVersion: 17,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(false),
					Backups:      []domain.BackupFacts{},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"pgbackrest.repository"},
		},
		{
			name: "Backup + WAL, no drill -> DEGRADED",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:      true,
					Inspectable:  true,
					Version:      "18.2",
					MajorVersion: 18,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(true),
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
					Running:      true,
					Inspectable:  true,
					Version:      "18.2",
					MajorVersion: 18,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(true),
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
						Status:     "success",
						FinishedAt: fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds: 45,
					},
				},
			},
			expectedStatus: domain.RecoverySafe,
		},
		{
			name: "Drill failed -> UNSAFE",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:      true,
					Inspectable:  true,
					Version:      "18.2",
					MajorVersion: 18,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(true),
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
						Status:     "failed",
						FinishedAt: fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds: 0,
					},
				},
			},
			expectedStatus: domain.RecoveryUnsafe,
			expectedFails:  []string{"recovery.drill_exists"},
		},
		{
			name: "Stale backup (> 7 days) -> DEGRADED with warning",
			facts: domain.Facts{
				Postgres: domain.PostgresFacts{
					Running:      true,
					Inspectable:  true,
					Version:      "18.2",
					MajorVersion: 18,
				},
				WAL: domain.WALFacts{
					Level:          "replica",
					ArchiveMode:    "on",
					ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
					LastArchivedAt: timePtr(fixedNow.Add(-5 * time.Minute)),
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:    true,
					Version:      "2.50",
					Configured:   true,
					Stanza:       "main",
					RepositoryOK: boolPtr(true),
					Backups: []domain.BackupFacts{
						{
							Label:     "20260820-000000F",
							Type:      "full",
							StartedAt: fixedNow.Add(-10 * 24 * time.Hour),
							StoppedAt: fixedNow.Add(-10 * 24 * time.Hour),
						},
					},
				},
				Recovery: domain.RecoveryFacts{
					LastDrill: &domain.DrillFacts{
						Status:     "success",
						FinishedAt: fixedNow.Add(-2 * 24 * time.Hour),
						RTOSeconds: 45,
					},
				},
			},
			expectedStatus: domain.RecoveryDegraded,
			expectedWarns:  []string{"pgbackrest.latest_backup"},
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

			// Verify expected failed check IDs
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
