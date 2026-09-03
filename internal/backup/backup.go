package backup

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/health"
	"github.com/minibikini/pgsafe/internal/restore"
)

type BackupOptions struct {
	Type   string // "full", "diff", "incr"
	Stanza string
}

type BackupReport struct {
	SchemaVersion   int                   `json:"schema_version"`
	ToolVersion     string                `json:"tool_version"`
	FinishedAt      time.Time             `json:"finished_at"`
	Status          string                `json:"status"` // "success" | "failed"
	Stanza          string                `json:"stanza"`
	BackupType      string                `json:"type"`   // "full" | "diff" | "incr"
	Label           string                `json:"label,omitempty"`
	LSNStart        string                `json:"lsn_start,omitempty"`
	LSNStop         string                `json:"lsn_stop,omitempty"`
	DurationSeconds float64               `json:"duration_seconds"`
	SizeBytes       int64                 `json:"size_bytes,omitempty"`
	RecoveryStatus  domain.RecoveryStatus `json:"recovery_status"`
	Error           *domain.OpError       `json:"error,omitempty"`
}

type Manager struct {
	Runner      exec.CommandRunner
	Discoverer  discovery.Discoverer
	Evaluator   health.Evaluator
	ToolVersion string
}

func NewManager(runner exec.CommandRunner, version string) *Manager {
	return &Manager{
		Runner:      runner,
		Discoverer:  discovery.NewDiscoverer(runner),
		Evaluator:   health.DefaultEvaluator{ToolVersion: version},
		ToolVersion: version,
	}
}

func (m *Manager) CreateBackup(ctx context.Context, opts BackupOptions) (BackupReport, error) {
	startTime := time.Now()

	report := BackupReport{
		SchemaVersion:  1,
		ToolVersion:    m.ToolVersion,
		Status:         "failed",
		RecoveryStatus: domain.RecoveryUnsafe,
	}

	// 1. Preflight discovery & validation
	facts, err := m.Discoverer.Discover(ctx)
	if err != nil {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDiscoveryFailed,
			Message: fmt.Sprintf("discovery failed before backup: %v", err),
		}
		return report, report.Error
	}

	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDiscoveryFailed,
			Message: "PostgreSQL is not running or uninspectable; cannot take backup",
			Detail:  facts.Postgres.InspectionError,
		}
		return report, report.Error
	}

	if !facts.PgBackRest.Installed {
		report.Error = &domain.OpError{
			Code:    "pgbackrest_not_installed",
			Message: "pgBackRest is not installed; cannot take backup",
		}
		return report, report.Error
	}

	if !facts.PgBackRest.Configured {
		report.Error = &domain.OpError{
			Code:    "pgbackrest_not_configured",
			Message: "pgBackRest is not configured; run 'pgsafe apply' first",
		}
		return report, report.Error
	}

	if facts.PgBackRest.MatchStatus != domain.StanzaMatchMatched {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeStanzaMismatch,
			Message: fmt.Sprintf("pgBackRest stanza match status is %q (expected 'matched'); cannot safely backup", facts.PgBackRest.MatchStatus),
		}
		return report, report.Error
	}

	// Exact stanza enforcement: no fallbacks to cluster name or "main"
	stanza := opts.Stanza
	if stanza != "" {
		if facts.PgBackRest.Stanza == "" || stanza != facts.PgBackRest.Stanza {
			report.Error = &domain.OpError{
				Code:    domain.ErrCodeStanzaMismatch,
				Message: fmt.Sprintf("requested stanza %q does not match discovered pgBackRest stanza %q", stanza, facts.PgBackRest.Stanza),
			}
			return report, report.Error
		}
	} else {
		stanza = facts.PgBackRest.Stanza
		if stanza == "" {
			report.Error = &domain.OpError{
				Code:    "pgbackrest_not_configured",
				Message: "pgBackRest stanza is not configured; run 'pgsafe apply' first",
			}
			return report, report.Error
		}
	}
	report.Stanza = stanza

	// Determine and validate backup type
	bType := strings.ToLower(opts.Type)
	if bType != "" && bType != "full" && bType != "diff" && bType != "incr" {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeBackupTypeInvalid,
			Message: fmt.Sprintf("invalid backup type %q; expected 'full', 'diff', or 'incr'", opts.Type),
		}
		return report, report.Error
	}

	if bType == "" {
		if len(facts.PgBackRest.Backups) == 0 {
			bType = "full"
		} else {
			bType = "incr"
		}
	} else if (bType == "incr" || bType == "diff") && len(facts.PgBackRest.Backups) == 0 {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeBackupBaseRequired,
			Message: fmt.Sprintf("cannot create %s backup: no previous backup exists in repository; run 'pgsafe backup --type=full' first", bType),
		}
		return report, report.Error
	}
	report.BackupType = bType

	// Pre-state capture for semantic postcondition verification
	preLabels := make(map[string]bool, len(facts.PgBackRest.Backups))
	for _, b := range facts.PgBackRest.Backups {
		preLabels[b.Label] = true
	}
	preSystemID := facts.Postgres.SystemIdentifier

	// 2. Execute pgbackrest backup via runuser (if root) or direct execution
	runner := m.Runner
	if runner == nil {
		runner = exec.Runner{}
	}

	var res exec.CommandResult
	var runErr error

	if os.Geteuid() == 0 {
		res, runErr = runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+stanza, "--type="+bType, "backup")
	} else {
		res, runErr = runner.Run(ctx, "pgbackrest", "--stanza="+stanza, "--type="+bType, "backup")
	}

	report.DurationSeconds = time.Since(startTime).Seconds()
	report.FinishedAt = time.Now().UTC()

	if runErr != nil || res.ExitCode != 0 {
		errMsg := strings.TrimSpace(string(res.Stderr))
		if errMsg == "" {
			errMsg = strings.TrimSpace(string(res.Stdout))
		}
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeBackupExecutionFailed,
			Message: fmt.Sprintf("pgbackrest backup failed (code %d): %s", res.ExitCode, errMsg),
			Detail:  string(res.Stderr),
		}
		return report, report.Error
	}

	// 3. Post-backup discovery and semantic verification
	evaluator := m.Evaluator
	if evaluator == nil {
		evaluator = health.DefaultEvaluator{ToolVersion: m.ToolVersion}
	}

	postFacts, postErr := m.Discoverer.Discover(ctx)
	if postErr != nil {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeBackupPostDiscovery,
			Message: fmt.Sprintf("discovery failed after backup: %v", postErr),
		}
		return report, report.Error
	}

	// Stanza and cluster identity must remain bound to current cluster
	if postFacts.Postgres.SystemIdentifier != preSystemID ||
		!postFacts.PgBackRest.Configured ||
		postFacts.PgBackRest.MatchStatus != domain.StanzaMatchMatched ||
		postFacts.PgBackRest.Stanza != stanza ||
		postFacts.PgBackRest.SystemIdentifier != preSystemID {
		report.Error = &domain.OpError{
			Code: domain.ErrCodeBackupIdentityMismatch,
			Message: fmt.Sprintf(
				"cluster identity or stanza changed during backup (expected stanza %s/sysid %s, got stanza %s/sysid %s/match %s/pgbackrest sysid %s)",
				stanza, preSystemID, postFacts.PgBackRest.Stanza, postFacts.Postgres.SystemIdentifier, postFacts.PgBackRest.MatchStatus, postFacts.PgBackRest.SystemIdentifier,
			),
		}
		return report, report.Error
	}

	// Find newly created backups that did not exist in pre-state
	var newBackups []domain.BackupFacts
	for _, b := range postFacts.PgBackRest.Backups {
		if !preLabels[b.Label] {
			newBackups = append(newBackups, b)
		}
	}

	if len(newBackups) == 0 {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeBackupNotCreated,
			Message: "pgbackrest backup command exited 0 but no newly created backup appeared in repository",
		}
		return report, report.Error
	}

	if len(newBackups) > 1 {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeBackupAmbiguousCreation,
			Message: fmt.Sprintf("ambiguous backup creation: expected exactly 1 new backup, found %d", len(newBackups)),
		}
		return report, report.Error
	}

	createdBackup := newBackups[0]
	if createdBackup.Label == "" || createdBackup.Type != bType || createdBackup.StoppedAt.IsZero() {
		report.Error = &domain.OpError{
			Code: domain.ErrCodeBackupPostDiscovery,
			Message: fmt.Sprintf(
				"newly created backup %q does not match expected criteria (type: %s vs expected %s, stopped_at: %s)",
				createdBackup.Label, createdBackup.Type, bType, createdBackup.StoppedAt.Format(time.RFC3339),
			),
		}
		return report, report.Error
	}

	// Authoritative metadata proof for newly created backup
	_, inspectErr := restore.InspectAndValidateBackup(
		ctx,
		runner,
		stanza,
		createdBackup.Label,
		preSystemID,
		false,
		"",
	)
	if inspectErr != nil {
		report.Error = mapBackupInspectError(inspectErr)
		return report, report.Error
	}

	report.Label = createdBackup.Label
	report.LSNStart = createdBackup.LSNStart
	report.LSNStop = createdBackup.LSNStop
	report.SizeBytes = createdBackup.SizeBytes

	healthReport := evaluator.Evaluate(postFacts)
	report.RecoveryStatus = healthReport.Status
	report.Status = "success"
	return report, nil
}

func mapBackupInspectError(err *domain.OpError) *domain.OpError {
	if err == nil {
		return nil
	}
	switch err.Code {
	case domain.ErrCodeTargetClusterMismatch, "stanza_status_unhealthy":
		return &domain.OpError{
			Code:    domain.ErrCodeBackupIdentityMismatch,
			Message: err.Message,
		}
	case "backup_not_found", "backup_inspection_failed":
		return &domain.OpError{
			Code:    domain.ErrCodeBackupPostDiscovery,
			Message: err.Message,
		}
	default:
		return err
	}
}
