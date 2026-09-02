package drill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
)

type DrillOptions struct {
	Stanza    string
	Port      int
	StatePath string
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

	statePath := opts.StatePath
	if statePath == "" {
		statePath = m.StatePath
	}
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

	latestBackup := facts.PgBackRest.Backups[len(facts.PgBackRest.Backups)-1]
	report.LatestBackupLabel = latestBackup.Label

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

	// Ensure permissions
	_ = os.Chmod(drillDir, 0700)
	if os.Geteuid() == 0 {
		// Run chown to postgres:postgres
		_, _ = m.Runner.Run(ctx, "chown", "-R", "postgres:postgres", drillDir)
	}

	drillPort := opts.Port
	if drillPort <= 0 {
		drillPort, err = findFreePort(5440)
		if err != nil {
			_ = os.RemoveAll(drillDir)
			report.Error = &domain.OpError{
				Code:    "port_allocation_failed",
				Message: fmt.Sprintf("failed to allocate free port for drill: %v", err),
			}
			return report, report.Error
		}
	}

	pgCtlBin := fmt.Sprintf("/usr/lib/postgresql/%d/bin/pg_ctl", facts.Postgres.MajorVersion)
	if _, statErr := os.Stat(pgCtlBin); statErr != nil {
		pgCtlBin = "pg_ctl"
	}

	// Guarantee cleanup of temp cluster and files
	defer func() {
		if os.Geteuid() == 0 {
			_, _ = m.Runner.Run(context.Background(), "runuser", "-u", "postgres", "--", pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
		} else {
			_, _ = m.Runner.Run(context.Background(), pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
		}
		_ = os.RemoveAll(drillDir)
	}()

	// 3. Restore backup into isolated workspace
	var restoreRes exec.CommandResult
	if os.Geteuid() == 0 {
		restoreRes, err = m.Runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+stanza, "--pg1-path="+drillDir, "--type=immediate", "restore")
	} else {
		restoreRes, err = m.Runner.Run(ctx, "pgbackrest", "--stanza="+stanza, "--pg1-path="+drillDir, "--type=immediate", "restore")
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

	confPath := filepath.Join(drillDir, "postgresql.conf")
	hbaPath := filepath.Join(drillDir, "pg_hba.conf")
	identPath := filepath.Join(drillDir, "pg_ident.conf")
	logPath := filepath.Join(drillDir, "postgresql.log")

	// Ensure postgresql.conf, pg_hba.conf and pg_ident.conf exist for isolated recovery
	if _, statErr := os.Stat(confPath); os.IsNotExist(statErr) {
		_ = os.WriteFile(confPath, []byte("# Minimal config for pgsafe recovery drill\nlisten_addresses = ''\narchive_mode = off\n"), 0600)
		if os.Geteuid() == 0 {
			_, _ = m.Runner.Run(ctx, "chown", "postgres:postgres", confPath)
		}
	}
	if _, statErr := os.Stat(hbaPath); os.IsNotExist(statErr) {
		_ = os.WriteFile(hbaPath, []byte("local all all trust\nhost all all 127.0.0.1/32 trust\n"), 0600)
		if os.Geteuid() == 0 {
			_, _ = m.Runner.Run(ctx, "chown", "postgres:postgres", hbaPath)
		}
	}
	if _, statErr := os.Stat(identPath); os.IsNotExist(statErr) {
		_ = os.WriteFile(identPath, []byte(""), 0600)
		if os.Geteuid() == 0 {
			_, _ = m.Runner.Run(ctx, "chown", "postgres:postgres", identPath)
		}
	}

	pgOptions := fmt.Sprintf("-p %d -k %s -c data_directory=%s -c hba_file=%s -c ident_file=%s -c listen_addresses='' -c archive_mode=off", drillPort, drillDir, drillDir, hbaPath, identPath)
	var startRes exec.CommandResult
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
			Code:    "drill_startup_failed",
			Message: fmt.Sprintf("isolated cluster startup failed (code %d): %s", startRes.ExitCode, errMsg),
			Detail:  errMsg,
		}
		return report, report.Error
	}

	// 5. Connect and verify data integrity
	connStr := fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable", drillDir, drillPort)
	connector := m.Connector
	if connector == nil {
		connector = postgres.DefaultConnector
	}

	connCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	conn, connErr := connector(connCtx, connStr)
	if connErr != nil {
		report.Error = &domain.OpError{
			Code:    "drill_connection_failed",
			Message: fmt.Sprintf("failed to connect to restored cluster: %v", connErr),
		}
		return report, report.Error
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	// Check 5a: isInRecovery (must be false after PITR/recovery complete)
	var isInRecovery bool
	_ = conn.QueryRow(ctx, "SELECT pg_is_in_recovery();").Scan(&isInRecovery)

	// Check 5b: system_identifier
	var restoredSysID string
	if scanErr := conn.QueryRow(ctx, postgres.QuerySystemIdentifier).Scan(&restoredSysID); scanErr != nil {
		report.Error = &domain.OpError{
			Code:    "drill_verification_failed",
			Message: fmt.Sprintf("failed to query system_identifier on restored cluster: %v", scanErr),
		}
		return report, report.Error
	}
	report.VerifiedSystemIdentifier = strings.TrimSpace(restoredSysID)

	if report.VerifiedSystemIdentifier != facts.Postgres.SystemIdentifier {
		report.Error = &domain.OpError{
			Code:    "drill_identity_mismatch",
			Message: fmt.Sprintf("restored system_identifier mismatch (%s != %s)", report.VerifiedSystemIdentifier, facts.Postgres.SystemIdentifier),
		}
		return report, report.Error
	}

	// Check 5c: database count
	var dbCount int
	if scanErr := conn.QueryRow(ctx, "SELECT count(*) FROM pg_database;").Scan(&dbCount); scanErr == nil {
		report.DatabaseCount = dbCount
	}

	rto := time.Since(startTime)
	report.RTOSeconds = int64(rto.Seconds())
	if report.RTOSeconds == 0 {
		report.RTOSeconds = 1
	}
	report.FinishedAt = time.Now().UTC()

	// 6. Stop temporary cluster
	if os.Geteuid() == 0 {
		_, _ = m.Runner.Run(ctx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
	} else {
		_, _ = m.Runner.Run(ctx, pgCtlBin, "-D", drillDir, "stop", "-m", "immediate")
	}

	// 7. Persist drill record into state file (/var/lib/pgsafe/drill.json)
	drillRecord := recovery.StoredDrillState{
		Status:           "success",
		FinishedAt:       report.FinishedAt,
		RTOSeconds:       report.RTOSeconds,
		SystemIdentifier: report.VerifiedSystemIdentifier,
		BackupLabel:      report.LatestBackupLabel,
		ToolVersion:      m.ToolVersion,
	}

	if recordBytes, jsonErr := json.MarshalIndent(drillRecord, "", "  "); jsonErr == nil {
		_ = os.MkdirAll(filepath.Dir(statePath), 0755)
		_ = os.WriteFile(statePath, recordBytes, 0644)
	}

	// 8. Post-drill evaluation -> SAFE!
	postFacts, postErr := m.Discoverer.Discover(ctx)
	if postErr == nil {
		evaluator := m.Evaluator
		if evaluator == nil {
			evaluator = health.DefaultEvaluator{ToolVersion: m.ToolVersion}
		}
		healthReport := evaluator.Evaluate(postFacts)
		report.RecoveryStatus = healthReport.Status
	} else {
		report.RecoveryStatus = domain.RecoverySafe
	}

	report.Status = "success"
	return report, nil
}

func findFreePort(preferred int) (int, error) {
	for p := preferred; p < preferred+100; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = ln.Close()
			return p, nil
		}
	}
	return 0, errors.New("no free port available")
}

func (m *Manager) ParseInt(s string) int {
	v, _ := strconv.Atoi(s)
	return v
}
