package drill

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/health"
	"github.com/minibikini/pgsafe/internal/postgres"
	"github.com/minibikini/pgsafe/internal/recovery"
	"github.com/minibikini/pgsafe/internal/restore"
)

type DrillOptions struct {
	Stanza string
	Port   int
}

type DrillReport struct {
	SchemaVersion            int                   `json:"schema_version"`
	ToolVersion              string                `json:"tool_version"`
	FinishedAt               time.Time             `json:"finished_at"`
	Status                   string                `json:"status"` // "success" | "failed"
	Stanza                   string                `json:"stanza"`
	VerifiedSystemIdentifier string                `json:"verified_system_identifier,omitempty"`
	DatabaseCount            int                   `json:"database_count,omitempty"`
	RTOSeconds               int64                 `json:"rto_seconds"`
	LatestBackupLabel        string                `json:"latest_backup_label,omitempty"`
	RecoveryStatus           domain.RecoveryStatus `json:"recovery_status"`
	Error                    *domain.OpError       `json:"error,omitempty"`
}

type Manager struct {
	Runner      exec.CommandRunner
	Discoverer  discovery.Discoverer
	Evaluator   health.Evaluator
	Connector   postgres.Connector
	ToolVersion string
	StatePath   string
	PgCtlPath   string
}

func NewManager(runner exec.CommandRunner, version string) *Manager {
	return &Manager{
		Runner:      runner,
		Discoverer:  discovery.NewDiscoverer(runner),
		Evaluator:   health.DefaultEvaluator{ToolVersion: version},
		Connector:   postgres.DefaultConnector,
		ToolVersion: version,
		StatePath:   recovery.DefaultDrillStatePath,
	}
}

func (m *Manager) RunDrill(ctx context.Context, opts DrillOptions) (DrillReport, error) {
	startTime := time.Now()

	statePath := m.StatePath
	if statePath == "" {
		statePath = recovery.DefaultDrillStatePath
	}

	report := DrillReport{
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
			Message: fmt.Sprintf("discovery failed before drill: %v", err),
		}
		return report, report.Error
	}

	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDiscoveryFailed,
			Message: "PostgreSQL is not running or uninspectable; cannot run drill",
			Detail:  facts.Postgres.InspectionError,
		}
		return report, report.Error
	}

	if !facts.PgBackRest.Configured || facts.PgBackRest.MatchStatus != domain.StanzaMatchMatched {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeStanzaMismatch,
			Message: "pgBackRest is not configured or stanza does not match active cluster",
		}
		return report, report.Error
	}

	if len(facts.PgBackRest.Backups) == 0 {
		report.Error = &domain.OpError{
			Code:    "no_backups_found",
			Message: "no backups available in repository to restore from; run 'pgsafe backup' first",
		}
		return report, report.Error
	}

	// Exact stanza matching: no guessing or cluster-name fallback
	stanza := opts.Stanza
	if stanza != "" {
		if facts.PgBackRest.Stanza == "" || stanza != facts.PgBackRest.Stanza {
			report.Error = &domain.OpError{
				Code:    domain.ErrCodeStanzaMismatch,
				Message: fmt.Sprintf("requested stanza %q does not match configured pgBackRest stanza %q", stanza, facts.PgBackRest.Stanza),
			}
			return report, report.Error
		}
	} else {
		stanza = facts.PgBackRest.Stanza
		if stanza == "" {
			report.Error = &domain.OpError{
				Code:    "pgbackrest_not_configured",
				Message: "pgBackRest is not configured; run 'pgsafe apply' first",
			}
			return report, report.Error
		}
	}
	report.Stanza = stanza

	// Deterministically select the latest backup
	latestBackup := domain.FindLatestBackup(facts.PgBackRest.Backups)
	if latestBackup == nil {
		report.Error = &domain.OpError{
			Code:    "no_backups_found",
			Message: "no valid backups found in repository",
		}
		return report, report.Error
	}
	selectedBackup := latestBackup.Label
	report.LatestBackupLabel = selectedBackup

	// P0-3 & P0-4: Authoritative pre-mutation proof BEFORE workspace creation or restore:
	// - exact stanza exists and is healthy
	// - exact selected backup exists
	// - referenced database generation exists and system_identifier matches active cluster
	// - user tablespaces are strictly forbidden to guarantee bounded workspace isolation
	_, inspectErr := restore.InspectAndValidateBackup(
		ctx,
		m.Runner,
		stanza,
		selectedBackup,
		facts.Postgres.SystemIdentifier,
		true,
		domain.ErrCodeDrillTablespacesUnsupported,
	)
	if inspectErr != nil {
		report.Error = mapDrillInspectError(inspectErr)
		return report, report.Error
	}

	// Validate exact pg_ctl binary (NO PATH FALLBACK!)
	pgCtlBin := m.PgCtlPath
	if pgCtlBin == "" {
		pgCtlBin = fmt.Sprintf("/usr/lib/postgresql/%d/bin/pg_ctl", facts.Postgres.MajorVersion)
	}
	if _, statErr := os.Stat(pgCtlBin); statErr != nil {
		report.Error = &domain.OpError{
			Code:    "verification_binary_not_found",
			Message: fmt.Sprintf("exact PostgreSQL %d binary %s does not exist or is not accessible", facts.Postgres.MajorVersion, pgCtlBin),
		}
		return report, report.Error
	}

	// 2. Prepare isolated workspace & port
	drillDir, err := os.MkdirTemp("/var/lib/postgresql", "pgsafe-drill-*")
	if err != nil {
		drillDir, err = os.MkdirTemp("/tmp", "pgsafe-drill-*")
		if err != nil {
			report.Error = &domain.OpError{
				Code:    "workspace_creation_failed",
				Message: fmt.Sprintf("failed to create temporary drill workspace: %v", err),
			}
			return report, report.Error
		}
	}

	var startAttempted bool
	var stopProven bool

	// Stateful fail-closed cleanup:
	// Invariant: NEVER delete PGDATA out from under a running or potentially running PostgreSQL process!
	// If start was ever attempted, only delete directory if process stop was positively proven.
	defer func() {
		if startAttempted && !stopProven {
			stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var stopRes exec.CommandResult
			var stopErr error
			if os.Geteuid() == 0 {
				stopRes, stopErr = m.Runner.Run(stopCtx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
			} else {
				stopRes, stopErr = m.Runner.Run(stopCtx, pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
			}
			if stopErr == nil && stopRes.ExitCode == 0 {
				stopProven = true
			}
		}

		if !startAttempted || stopProven {
			_ = os.RemoveAll(drillDir)
		}
	}()

	// Ensure permissions
	_ = os.Chmod(drillDir, 0700)
	if os.Geteuid() == 0 {
		_, _ = m.Runner.Run(ctx, "chown", "-R", "postgres:postgres", drillDir)
	}

	drillPort := opts.Port
	if drillPort <= 0 {
		drillPort, err = restore.FindFreePort(5440)
		if err != nil {
			report.Error = &domain.OpError{
				Code:    "port_allocation_failed",
				Message: fmt.Sprintf("failed to allocate free port for drill: %v", err),
			}
			return report, report.Error
		}
	}

	// 3. Restore backup into isolated workspace with explicit --set, --type=immediate, --target-action=promote
	restoreArgs := []string{
		"pgbackrest",
		"--stanza=" + stanza,
		"--set=" + selectedBackup,
		"--pg1-path=" + drillDir,
		"--type=immediate",
		"--target-action=promote",
		"restore",
	}

	var restoreRes exec.CommandResult
	if os.Geteuid() == 0 {
		cmdArgs := append([]string{"runuser", "-u", "postgres", "--"}, restoreArgs...)
		restoreRes, err = m.Runner.Run(ctx, cmdArgs[0], cmdArgs[1:]...)
	} else {
		restoreRes, err = m.Runner.Run(ctx, restoreArgs[0], restoreArgs[1:]...)
	}

	if err != nil || restoreRes.ExitCode != 0 {
		errMsg := strings.TrimSpace(string(restoreRes.Stderr))
		if errMsg == "" {
			errMsg = strings.TrimSpace(string(restoreRes.Stdout))
		}
		report.Error = &domain.OpError{
			Code:    "restore_execution_failed",
			Message: fmt.Sprintf("pgbackrest restore failed (code %d): %s", restoreRes.ExitCode, errMsg),
			Detail:  string(restoreRes.Stderr),
		}
		return report, report.Error
	}

	// P1-8: Inspect restored postgresql.auto.conf before start against exact expected recovery semantics.
	autoConfPath := filepath.Join(drillDir, "postgresql.auto.conf")
	autoData, readErr := os.ReadFile(autoConfPath)
	if readErr != nil {
		report.Error = &domain.OpError{
			Code:    "restored_config_uninspectable",
			Message: fmt.Sprintf("failed to read restored postgresql.auto.conf: %v", readErr),
		}
		return report, report.Error
	}
	if confErr := restore.ValidateAutoConf(string(autoData), drillDir, stanza); confErr != nil {
		report.Error = confErr
		return report, report.Error
	}

	// P1-8: Generate dedicated, invocation-owned verification configs (never trusting host/restored settings)
	verifyConfPath, verifyHbaPath, verifyIdentPath, logPath, confErr := restore.WriteVerificationConfigs(drillDir, drillPort, m.Runner)
	if confErr != nil {
		report.Error = &domain.OpError{
			Code:    "verification_config_failed",
			Message: fmt.Sprintf("failed to write verification config: %v", confErr),
		}
		return report, report.Error
	}

	// 4. Start isolated verification cluster with explicit config_file override
	pgOptions := fmt.Sprintf(
		"-c config_file='%s' -c hba_file='%s' -c ident_file='%s' -c data_directory='%s' -p %d -k '%s' -c listen_addresses='' -c archive_mode=off",
		verifyConfPath,
		verifyHbaPath,
		verifyIdentPath,
		drillDir,
		drillPort,
		drillDir,
	)
	var startRes exec.CommandResult

	startAttempted = true
	if os.Geteuid() == 0 {
		startRes, err = m.Runner.Run(ctx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", drillDir, "-l", logPath, "-o", pgOptions, "-w", "start")
	} else {
		startRes, err = m.Runner.Run(ctx, pgCtlBin, "-D", drillDir, "-l", logPath, "-o", pgOptions, "-w", "start")
	}

	if err != nil || startRes.ExitCode != 0 {
		errMsg := strings.TrimSpace(string(startRes.Stderr))
		if errMsg == "" {
			errMsg = strings.TrimSpace(string(startRes.Stdout))
		}
		if logData, readErr := os.ReadFile(logPath); readErr == nil && len(logData) > 0 {
			errMsg = fmt.Sprintf("%s\nServer log:\n%s", errMsg, string(logData))
		}
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillStartupFailed,
			Message: fmt.Sprintf("isolated cluster startup failed (code %d): %s", startRes.ExitCode, errMsg),
			Detail:  errMsg,
		}
		return report, report.Error
	}

	// 5. Connect and verify data integrity bounded by verifyCtx
	connStr := fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable", drillDir, drillPort)
	connector := m.Connector
	if connector == nil {
		connector = postgres.DefaultConnector
	}

	verifyCtx, verifyCancel := context.WithTimeout(ctx, 15*time.Second)
	defer verifyCancel()

	conn, connErr := connector(verifyCtx, connStr)
	if connErr != nil {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillConnectionFailed,
			Message: fmt.Sprintf("failed to connect to restored cluster: %v", connErr),
		}
		return report, report.Error
	}
	defer func() {
		_ = conn.Close(context.Background())
	}()

	// P0-2: Check 5a: isInRecovery must be queried and become false (cluster promoted)
	isInRecovery := true
	for {
		var scanErr error
		if scanErr = conn.QueryRow(verifyCtx, "SELECT pg_is_in_recovery();").Scan(&isInRecovery); scanErr == nil && !isInRecovery {
			break
		}
		select {
		case <-verifyCtx.Done():
			report.Error = &domain.OpError{
				Code:    domain.ErrCodeDrillVerifyFailed,
				Message: "timeout or cancellation while awaiting cluster promotion",
			}
			return report, report.Error
		case <-time.After(100 * time.Millisecond):
		}
	}
	if isInRecovery {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillVerifyFailed,
			Message: "restored cluster remains in recovery mode (pg_is_in_recovery() == true); promote failed",
		}
		return report, report.Error
	}

	// Check 5b: system_identifier must query successfully and match active cluster
	var restoredSysID string
	if scanErr := conn.QueryRow(verifyCtx, postgres.QuerySystemIdentifier).Scan(&restoredSysID); scanErr != nil {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillVerifyFailed,
			Message: fmt.Sprintf("failed to query system_identifier on restored cluster: %v", scanErr),
		}
		return report, report.Error
	}
	report.VerifiedSystemIdentifier = strings.TrimSpace(restoredSysID)

	if report.VerifiedSystemIdentifier != facts.Postgres.SystemIdentifier {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillIdentityMismatch,
			Message: fmt.Sprintf("restored system_identifier mismatch (%s != %s)", report.VerifiedSystemIdentifier, facts.Postgres.SystemIdentifier),
		}
		return report, report.Error
	}

	// Check 5c: database catalog query must succeed
	var dbCount int
	if scanErr := conn.QueryRow(verifyCtx, "SELECT count(*) FROM pg_database;").Scan(&dbCount); scanErr != nil {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillVerifyFailed,
			Message: fmt.Sprintf("failed to query database catalog on restored cluster: %v", scanErr),
		}
		return report, report.Error
	}
	report.DatabaseCount = dbCount

	rto := time.Since(startTime)
	report.RTOSeconds = int64(rto.Seconds())
	if report.RTOSeconds == 0 {
		report.RTOSeconds = 1
	}
	report.FinishedAt = time.Now().UTC()

	// P0-1: 6. Stop temporary cluster with bounded context and synchronous retry.
	// Invariant: NEVER write success evidence without positive stop proof!
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopCancel()

	var stopRes exec.CommandResult
	var stopErr error
	if os.Geteuid() == 0 {
		stopRes, stopErr = m.Runner.Run(stopCtx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
	} else {
		stopRes, stopErr = m.Runner.Run(stopCtx, pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
	}

	if stopErr == nil && stopRes.ExitCode == 0 {
		stopProven = true
	} else {
		// Bounded synchronous retry
		time.Sleep(500 * time.Millisecond)
		retryCtx, retryCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer retryCancel()
		if os.Geteuid() == 0 {
			stopRes, stopErr = m.Runner.Run(retryCtx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
		} else {
			stopRes, stopErr = m.Runner.Run(retryCtx, pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
		}
		if stopErr == nil && stopRes.ExitCode == 0 {
			stopProven = true
		}
	}

	if !stopProven {
		errMsg := strings.TrimSpace(string(stopRes.Stderr))
		if errMsg == "" {
			errMsg = strings.TrimSpace(string(stopRes.Stdout))
		}
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillStopFailed,
			Message: fmt.Sprintf("failed to positively stop verification cluster (code %d): %s; workspace preserved at %s", stopRes.ExitCode, errMsg, drillDir),
		}
		report.Status = "failed"
		report.RecoveryStatus = domain.RecoveryUnsafe
		return report, report.Error
	}

	// P0-1: 7. Persist drill record into state file atomically with fsync ONLY AFTER STOP IS POSITIVELY PROVEN!
	drillRecord := recovery.StoredDrillState{
		SchemaVersion:    recovery.CurrentDrillSchemaVersion,
		Status:           "success",
		FinishedAt:       report.FinishedAt,
		RTOSeconds:       report.RTOSeconds,
		SystemIdentifier: report.VerifiedSystemIdentifier,
		BackupLabel:      report.LatestBackupLabel,
		ToolVersion:      m.ToolVersion,
	}

	if persistErr := recovery.WriteDrillState(statePath, drillRecord); persistErr != nil {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillPersistFailed,
			Message: fmt.Sprintf("failed to persist recovery drill evidence to %s: %v", statePath, persistErr),
		}
		return report, report.Error
	}

	// 8. Post-drill evaluation: never synthesize SAFE on error!
	postFacts, postErr := m.Discoverer.Discover(ctx)
	if postErr != nil {
		report.RecoveryStatus = domain.RecoveryDegraded
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDrillPostDiscovery,
			Message: fmt.Sprintf("post-drill discovery failed: %v", postErr),
		}
		return report, report.Error
	}

	evaluator := m.Evaluator
	if evaluator == nil {
		evaluator = health.DefaultEvaluator{ToolVersion: m.ToolVersion}
	}
	healthReport := evaluator.Evaluate(postFacts)
	report.RecoveryStatus = healthReport.Status

	report.Status = "success"
	return report, nil
}

func (m *Manager) ParseInt(s string) int {
	v, _ := strconv.Atoi(s)
	return v
}

func mapDrillInspectError(err *domain.OpError) *domain.OpError {
	if err == nil {
		return nil
	}
	switch err.Code {
	case domain.ErrCodeTargetClusterMismatch:
		return &domain.OpError{
			Code:    domain.ErrCodeDrillIdentityMismatch,
			Message: err.Message,
		}
	case "backup_not_found":
		return &domain.OpError{
			Code:    "no_backups_found",
			Message: err.Message,
		}
	case "backup_inspection_failed", "stanza_status_unhealthy":
		return &domain.OpError{
			Code:    "restore_execution_failed",
			Message: err.Message,
		}
	case domain.ErrCodeDrillTablespacesUnsupported:
		return err
	default:
		return err
	}
}
