package health

import (
	"strconv"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
)

type Evaluator interface {
	Evaluate(facts domain.Facts) domain.Report
}

type DefaultEvaluator struct {
	Now         func() time.Time
	ToolVersion string
}

func NewEvaluator() DefaultEvaluator {
	return DefaultEvaluator{
		Now: func() time.Time {
			return time.Now().UTC()
		},
		ToolVersion: "0.1.0",
	}
}

func (e DefaultEvaluator) Evaluate(facts domain.Facts) domain.Report {
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now()
	}

	toolVersion := e.ToolVersion
	if toolVersion == "" {
		toolVersion = "0.1.0"
	}

	var checks []domain.CheckResult

	// 1. Postgres running
	checks = append(checks, evaluatePostgresRunning(facts))

	// 2. Postgres inspectable
	if c := evaluatePostgresInspectable(facts); c != nil {
		checks = append(checks, *c)
	}

	// 3. Postgres version
	if c := evaluatePostgresVersion(facts); c != nil {
		checks = append(checks, *c)
	}

	// 4. Postgres wal_level
	if c := evaluateWALLevel(facts); c != nil {
		checks = append(checks, *c)
	}

	// 5. WAL archive_mode
	if c := evaluateArchiveMode(facts); c != nil {
		checks = append(checks, *c)
	}

	// 6. WAL archive_command
	if c := evaluateArchiveCommand(facts); c != nil {
		checks = append(checks, *c)
	}

	// 7. WAL last_archived
	if c := evaluateLastArchived(facts); c != nil {
		checks = append(checks, *c)
	}

	// 8. pgBackRest installed
	checks = append(checks, evaluatePgBackRestInstalled(facts))

	// 9. pgBackRest configured
	if c := evaluatePgBackRestConfigured(facts); c != nil {
		checks = append(checks, *c)
	}

	// 10. pgBackRest repository
	if c := evaluatePgBackRestRepository(facts); c != nil {
		checks = append(checks, *c)
	}

	// 11. pgBackRest backups
	checks = append(checks, evaluatePgBackRestBackups(facts, now)...)

	// 12. Recovery drill
	checks = append(checks, evaluateRecoveryDrill(facts, now)...)

	// Derive top-level status
	var hasFail, hasWarn bool
	for _, check := range checks {
		switch check.Status {
		case domain.CheckFail:
			hasFail = true
		case domain.CheckWarn:
			hasWarn = true
		}
	}

	var status domain.RecoveryStatus
	if hasFail {
		status = domain.RecoveryUnsafe
	} else if hasWarn || facts.Recovery.LastDrill == nil || !isRecoveryProven(facts, now) {
		status = domain.RecoveryDegraded
	} else {
		status = domain.RecoverySafe
	}

	return domain.Report{
		SchemaVersion: 1,
		ToolVersion:   toolVersion,
		GeneratedAt:   now,
		Status:        status,
		Facts:         facts,
		Checks:        checks,
	}
}

// IsStructurallyValidDrillEvidence checks whether a DrillFacts object satisfies minimum structural invariants.
func IsStructurallyValidDrillEvidence(ld *domain.DrillFacts, now time.Time) bool {
	if ld == nil {
		return false
	}
	if ld.SchemaVersion != 1 {
		return false
	}
	if ld.Status != "success" {
		return false
	}
	if ld.FinishedAt.IsZero() {
		return false
	}
	if ld.FinishedAt.After(now.Add(2 * time.Minute)) {
		return false
	}
	if ld.RTOSeconds <= 0 {
		return false
	}
	if ld.SystemIdentifier == "" {
		return false
	}
	if _, err := strconv.ParseUint(ld.SystemIdentifier, 10, 64); err != nil {
		return false
	}
	if ld.BackupLabel == "" {
		return false
	}
	if ld.ToolVersion == "" {
		return false
	}
	return true
}

func isRecoveryProven(facts domain.Facts, now time.Time) bool {
	if facts.Recovery.InspectionError != "" || facts.Recovery.LastDrill == nil {
		return false
	}
	ld := facts.Recovery.LastDrill
	if !IsStructurallyValidDrillEvidence(ld, now) {
		return false
	}
	if facts.Postgres.SystemIdentifier != "" && ld.SystemIdentifier != facts.Postgres.SystemIdentifier {
		return false
	}
	backupFound := false
	for _, b := range facts.PgBackRest.Backups {
		if b.Label == ld.BackupLabel {
			backupFound = true
			break
		}
	}
	return backupFound
}

