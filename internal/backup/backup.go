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

	stanza := opts.Stanza
	if stanza == "" {
		stanza = facts.PgBackRest.Stanza
	}
	if stanza == "" {
		stanza = facts.Postgres.ClusterName
	}
	if stanza == "" {
		stanza = "main"
	}
	report.Stanza = stanza

	// Determine backup type
	bType := strings.ToLower(opts.Type)
	if bType == "" {
		if len(facts.PgBackRest.Backups) == 0 {
			bType = "full"
		} else {
			bType = "incr"
		}
	} else if (bType == "incr" || bType == "diff") && len(facts.PgBackRest.Backups) == 0 {
		// If requested incremental/diff but no prior backup exists, fallback to full
		bType = "full"
	}
	report.BackupType = bType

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
			Code:    "backup_execution_failed",
			Message: fmt.Sprintf("pgbackrest backup failed (code %d): %s", res.ExitCode, errMsg),
			Detail:  string(res.Stderr),
		}
		return report, report.Error
	}

	// 3. Post-backup discovery and verification
	evaluator := m.Evaluator
	if evaluator == nil {
		evaluator = health.DefaultEvaluator{ToolVersion: m.ToolVersion}
	}

	postFacts, postErr := m.Discoverer.Discover(ctx)
	if postErr == nil {
		healthReport := evaluator.Evaluate(postFacts)
		report.RecoveryStatus = healthReport.Status

		// Find the latest backup
		if len(postFacts.PgBackRest.Backups) > 0 {
			latest := postFacts.PgBackRest.Backups[len(postFacts.PgBackRest.Backups)-1]
			report.Label = latest.Label
			report.LSNStart = latest.LSNStart
			report.LSNStop = latest.LSNStop
			report.SizeBytes = latest.SizeBytes
		}
	}

	report.Status = "success"
	return report, nil
}
