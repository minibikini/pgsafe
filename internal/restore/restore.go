package restore

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/pgbackrest"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type RestoreOptions struct {
	TargetPath          string
	BackupLabel         string
	Stanza              string
	Port                int
	VerificationTimeout time.Duration
}

type RestoreReport struct {
	SchemaVersion            int             `json:"schema_version"`
	ToolVersion              string          `json:"tool_version"`
	FinishedAt               time.Time       `json:"finished_at"`
	Status                   string          `json:"status"` // "success" | "failed"
	Stanza                   string          `json:"stanza"`
	BackupLabel              string          `json:"backup_label"`
	TargetPath               string          `json:"target_path"`
	VerifiedSystemIdentifier string          `json:"verified_system_identifier,omitempty"`
	DatabaseCount            int             `json:"database_count,omitempty"`
	DurationSeconds          int64           `json:"duration_seconds"`
	Error                    *domain.OpError `json:"error,omitempty"`
}

type Manager struct {
	Runner      exec.CommandRunner
	Discoverer  discovery.Discoverer
	Connector   postgres.Connector
	ToolVersion string
	PgCtlPath   string
}

func NewManager(runner exec.CommandRunner, version string) *Manager {
	return &Manager{
		Runner:      runner,
		Discoverer:  discovery.NewDiscoverer(runner),
		Connector:   postgres.DefaultConnector,
		ToolVersion: version,
	}
}

func ValidateAutoConf(content, cleanTarget, stanza string) *domain.OpError {
	scanner := bufio.NewScanner(strings.NewReader(content))
	var foundRestoreCommand, foundRecoveryTarget, foundTargetAction bool

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return &domain.OpError{
				Code:    "restored_config_unsafe",
				Message: fmt.Sprintf("invalid syntax in postgresql.auto.conf: %q", line),
			}
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		valClean := strings.Trim(val, "'\"")

		switch key {
		case "restore_command":
			// Strict character whitelist for restore_command: reject any shell control operators
			for _, r := range valClean {
				if !IsSafeRestoreCommandChar(r) {
					return &domain.OpError{
						Code:    "restored_config_unsafe",
						Message: fmt.Sprintf("restore_command in postgresql.auto.conf contains disallowed character %q", r),
					}
				}
			}

			fields := strings.Fields(valClean)
			if len(fields) != 6 {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("restore_command in postgresql.auto.conf has unexpected token count (%d != 6): %q", len(fields), valClean),
				}
			}

			// Token 0: strictly trusted pgbackrest executable
			if fields[0] != "pgbackrest" && fields[0] != "/usr/bin/pgbackrest" {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("restore_command executable %q is not trusted pgbackrest", fields[0]),
				}
			}

			// Tokens 1 & 2: exact --pg1-path and --stanza flags
			expectedPath := "--pg1-path=" + cleanTarget
			expectedStanza := "--stanza=" + stanza
			if (fields[1] != expectedPath || fields[2] != expectedStanza) &&
				(fields[1] != expectedStanza || fields[2] != expectedPath) {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("restore_command flags %q, %q do not match expected %q, %q", fields[1], fields[2], expectedPath, expectedStanza),
				}
			}

			// Token 3: exact action
			if fields[3] != "archive-get" {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("restore_command action %q is not 'archive-get'", fields[3]),
				}
			}

			// Token 4: exact source argument
			if fields[4] != "%f" {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("restore_command source argument %q is not '%%f'", fields[4]),
				}
			}

			// Token 5: exact destination argument (%p or "%p")
			dest := strings.Trim(fields[5], "\"")
			if dest != "%p" {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("restore_command destination argument %q is not '%%p'", fields[5]),
				}
			}

			foundRestoreCommand = true

		case "recovery_target":
			if valClean != "immediate" {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("unexpected recovery_target %q in postgresql.auto.conf; expected 'immediate'", valClean),
				}
			}
			foundRecoveryTarget = true

		case "recovery_target_action":
			if valClean != "promote" {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("unexpected recovery_target_action %q in postgresql.auto.conf; expected 'promote'", valClean),
				}
			}
			foundTargetAction = true

		case "recovery_target_timeline":
			if valClean != "current" && valClean != "latest" {
				return &domain.OpError{
					Code:    "restored_config_unsafe",
					Message: fmt.Sprintf("unexpected recovery_target_timeline %q in postgresql.auto.conf; expected 'current'", valClean),
				}
			}

		case "primary_conninfo", "primary_slot_name":
			return &domain.OpError{
				Code:    "restored_config_unsafe",
				Message: fmt.Sprintf("postgresql.auto.conf contains standby replication setting %q which is unsupported for isolated restore", key),
			}

		default:
			return &domain.OpError{
				Code:    "restored_config_unsafe",
				Message: fmt.Sprintf("restored postgresql.auto.conf contains non-recovery or unsafe setting %q; verification cannot safely proceed without risking uncontained side effects", key),
			}
		}
	}

	if scanErr := scanner.Err(); scanErr != nil {
		return &domain.OpError{
			Code:    "restored_config_uninspectable",
			Message: fmt.Sprintf("failed to parse restored postgresql.auto.conf: %v", scanErr),
		}
	}

	if !foundRestoreCommand || !foundRecoveryTarget || !foundTargetAction {
		return &domain.OpError{
			Code:    "restored_config_unsafe",
			Message: "restored postgresql.auto.conf is missing mandatory recovery settings (restore_command, recovery_target, recovery_target_action)",
		}
	}

	return nil
}

func (m *Manager) RunRestore(ctx context.Context, opts RestoreOptions) (RestoreReport, error) {
	startTime := time.Now()

	report := RestoreReport{
		SchemaVersion: 1,
		ToolVersion:   m.ToolVersion,
		Status:        "failed",
	}

	// 0. Initial target path presence validation before any discovery/mutation
	if opts.TargetPath == "" {
		report.Error = &domain.OpError{
			Code:    "missing_target_path",
			Message: "target path must be specified via --target",
		}
		return report, report.Error
	}

	// 1. Preflight discovery & validation
	facts, err := m.Discoverer.Discover(ctx)
	if err != nil {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDiscoveryFailed,
			Message: fmt.Sprintf("discovery failed before restore: %v", err),
		}
		return report, report.Error
	}

	if !facts.Postgres.Running || !facts.Postgres.Inspectable {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeDiscoveryFailed,
			Message: "PostgreSQL target cluster is not running or uninspectable; cannot safely restore",
			Detail:  facts.Postgres.InspectionError,
		}
		return report, report.Error
	}

	if !facts.PgBackRest.Configured || facts.PgBackRest.MatchStatus != domain.StanzaMatchMatched {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeStanzaMismatch,
			Message: "pgBackRest is not configured or stanza does not match target cluster",
		}
		return report, report.Error
	}

	// Fail-closed stanza: no silent fallback
	if facts.PgBackRest.Stanza == "" {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeStanzaMismatch,
			Message: "no matched pgBackRest stanza discovered for target cluster",
		}
		return report, report.Error
	}

	// Explicit stanza validation: user-specified stanza MUST exactly equal discovered matched stanza
	if opts.Stanza != "" && opts.Stanza != facts.PgBackRest.Stanza {
		report.Error = &domain.OpError{
			Code:    domain.ErrCodeStanzaMismatch,
			Message: fmt.Sprintf("specified stanza %q does not match active cluster stanza %q", opts.Stanza, facts.PgBackRest.Stanza),
		}
		return report, report.Error
	}

	stanza := facts.PgBackRest.Stanza
	report.Stanza = stanza

	if len(facts.PgBackRest.Backups) == 0 {
		report.Error = &domain.OpError{
			Code:    "no_backups_found",
			Message: "no backups available in repository to restore from",
		}
		return report, report.Error
	}

	// 2. Backup selection
	selectedBackup := ""
	if opts.BackupLabel != "" {
		found := false
		for _, b := range facts.PgBackRest.Backups {
			if b.Label == opts.BackupLabel {
				found = true
				selectedBackup = b.Label
				break
			}
		}
		if !found {
			report.Error = &domain.OpError{
				Code:    "backup_not_found",
				Message: fmt.Sprintf("backup %s does not exist in repository stanza %s", opts.BackupLabel, stanza),
			}
			return report, report.Error
		}
	} else {
		// Default to latest usable backup (evaluated by StoppedAt timestamp + label tie-break)
		latest := domain.FindLatestBackup(facts.PgBackRest.Backups)
		selectedBackup = latest.Label
	}
	report.BackupLabel = selectedBackup

	// 3. Target directory validation (before any command execution or directory creation)
	cleanTarget, valErr := validateTargetPath(opts.TargetPath, facts.Postgres)
	if valErr != nil {
		report.Error = valErr
		return report, report.Error
	}
	report.TargetPath = cleanTarget

	// 4. Final pre-mutation proof: inspect authoritative pgbackrest repository metadata.
	// Positively proves:
	// - exact stanza exists and is healthy
	// - exact selected backup exists in metadata
	// - selected backup references a valid database generation (database.id > 0)
	// - that exact DB generation exists in stanza.db[] and its system_identifier equals active cluster
	// - backup has zero user tablespaces
	_, inspectErr := InspectAndValidateBackup(
		ctx,
		m.Runner,
		stanza,
		selectedBackup,
		facts.Postgres.SystemIdentifier,
		true,
		"restore_tablespaces_unsupported",
	)
	if inspectErr != nil {
		report.Error = inspectErr
		return report, report.Error
	}

	// 5. Target directory creation: Target MUST NOT exist; pgsafe creates it and owns its lifecycle
	if mkErr := os.Mkdir(cleanTarget, 0700); mkErr != nil {
		report.Error = &domain.OpError{
			Code:    "target_creation_failed",
			Message: fmt.Sprintf("failed to create target directory %s: %v", cleanTarget, mkErr),
		}
		return report, report.Error
	}

	// Ensure ownership: if root, chown to postgres:postgres
	_ = os.Chmod(cleanTarget, 0700)
	if os.Geteuid() == 0 {
		_, _ = m.Runner.Run(ctx, "chown", "-R", "postgres:postgres", cleanTarget)
	}

	// Exact major pg_ctl path resolution: NO fallback to PATH!
	pgCtlBin := m.PgCtlPath
	if pgCtlBin == "" {
		pgCtlBin = fmt.Sprintf("/usr/lib/postgresql/%d/bin/pg_ctl", facts.Postgres.MajorVersion)
	}
	if _, statErr := os.Stat(pgCtlBin); statErr != nil {
		_ = os.RemoveAll(cleanTarget)
		report.Error = &domain.OpError{
			Code:    "verification_binary_not_found",
			Message: fmt.Sprintf("exact PostgreSQL %d binary %s does not exist or is not accessible", facts.Postgres.MajorVersion, pgCtlBin),
		}
		return report, report.Error
	}

	var startAttempted bool
	var stopProven bool

	// Stateful fail-closed cleanup:
	// If start was ever attempted, only remove directory if process stop was POSITIVELY PROVEN!
	// If stop cannot be proven, preserve directories for manual recovery/inspection!
	defer func() {
		if startAttempted && !stopProven {
			stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var stopRes exec.CommandResult
			var stopErr error
			if os.Geteuid() == 0 {
				stopRes, stopErr = m.Runner.Run(stopCtx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", cleanTarget, "stop", "-m", "immediate")
			} else {
				stopRes, stopErr = m.Runner.Run(stopCtx, pgCtlBin, "-D", cleanTarget, "stop", "-m", "immediate")
			}
			if stopErr == nil && stopRes.ExitCode == 0 {
				stopProven = true
			}
		}

		if report.Status != "success" {
			// Invariant: NEVER delete PGDATA out from under a running or potentially running PostgreSQL process!
			if !startAttempted || stopProven {
				_ = os.RemoveAll(cleanTarget)
			}
		}
	}()

	// 6. Restore execution via pgBackRest with explicit promote
	restoreArgs := []string{
		"pgbackrest",
		"--stanza=" + stanza,
		"--pg1-path=" + cleanTarget,
		"--set=" + selectedBackup,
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

	// 7. Inspect restored postgresql.auto.conf: mandatory for PostgreSQL >= 12. Must be readable and safe!
	autoConfPath := filepath.Join(cleanTarget, "postgresql.auto.conf")
	autoData, readErr := os.ReadFile(autoConfPath)
	if readErr != nil {
		report.Error = &domain.OpError{
			Code:    "restored_config_uninspectable",
			Message: fmt.Sprintf("failed to read restored postgresql.auto.conf: %v", readErr),
		}
		return report, report.Error
	}
	if confErr := ValidateAutoConf(string(autoData), cleanTarget, stanza); confErr != nil {
		report.Error = confErr
		return report, report.Error
	}

	// 8. Independent verification
	restorePort := opts.Port
	if restorePort <= 0 {
		var portErr error
		restorePort, portErr = FindFreePort(5440)
		if portErr != nil {
			report.Error = &domain.OpError{
				Code:    "port_allocation_failed",
				Message: fmt.Sprintf("failed to allocate free port for verification: %v", portErr),
			}
			return report, report.Error
		}
	}

	verifyConfPath, verifyHbaPath, verifyIdentPath, logPath, confErr := WriteVerificationConfigs(cleanTarget, restorePort, m.Runner)
	if confErr != nil {
		report.Error = &domain.OpError{
			Code:    "verification_config_failed",
			Message: fmt.Sprintf("failed to write verification config: %v", confErr),
		}
		return report, report.Error
	}

	// Runtime overrides: launch postgres with explicit config_file pointing to our dedicated verifyConfPath
	pgOptions := fmt.Sprintf(
		"-c config_file='%s' -c hba_file='%s' -c ident_file='%s' -c data_directory='%s' -p %d -k '%s' -c listen_addresses='' -c archive_mode=off",
		verifyConfPath,
		verifyHbaPath,
		verifyIdentPath,
		cleanTarget,
		restorePort,
		cleanTarget,
	)

	startAttempted = true
	var startRes exec.CommandResult
	if os.Geteuid() == 0 {
		startRes, err = m.Runner.Run(ctx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", cleanTarget, "-l", logPath, "-o", pgOptions, "-w", "start")
	} else {
		startRes, err = m.Runner.Run(ctx, pgCtlBin, "-D", cleanTarget, "-l", logPath, "-o", pgOptions, "-w", "start")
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
			Code:    "restore_startup_failed",
			Message: fmt.Sprintf("verification cluster startup failed (code %d): %s", startRes.ExitCode, errMsg),
			Detail:  errMsg,
		}
		return report, report.Error
	}

	// Connect and verify exact cluster identity & recovery status bounded by verifyCtx
	connStr := fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable", cleanTarget, restorePort)
	connector := m.Connector
	if connector == nil {
		connector = postgres.DefaultConnector
	}

	promoteTimeout := opts.VerificationTimeout
	if promoteTimeout <= 0 {
		promoteTimeout = 15 * time.Second
	}

	verifyCtx, verifyCancel := context.WithTimeout(ctx, promoteTimeout)
	defer verifyCancel()

	conn, connErr := connector(verifyCtx, connStr)
	if connErr != nil {
		report.Error = &domain.OpError{
			Code:    "restore_connection_failed",
			Message: fmt.Sprintf("failed to connect to verification cluster: %v", connErr),
		}
		return report, report.Error
	}
	defer func() {
		_ = conn.Close(context.Background())
	}()

	// Invariant: cluster MUST NOT be in recovery after promote!
	// Poll until recovery replay finishes and promote completes (bounded by verifyCtx)
	isInRecovery := true
	for {
		var scanErr error
		if scanErr = conn.QueryRow(verifyCtx, "SELECT pg_is_in_recovery();").Scan(&isInRecovery); scanErr == nil && !isInRecovery {
			break
		}
		select {
		case <-verifyCtx.Done():
			report.Error = &domain.OpError{
				Code:    "restore_verification_failed",
				Message: "timeout or cancellation while awaiting cluster promotion",
			}
			return report, report.Error
		case <-time.After(100 * time.Millisecond):
		}
	}
	if isInRecovery {
		report.Error = &domain.OpError{
			Code:    "restore_verification_failed",
			Message: "restored cluster remains in recovery mode (pg_is_in_recovery() == true); promote failed",
		}
		return report, report.Error
	}

	// Invariant: system_identifier must match target cluster
	var restoredSysID string
	if scanErr := conn.QueryRow(verifyCtx, postgres.QuerySystemIdentifier).Scan(&restoredSysID); scanErr != nil {
		report.Error = &domain.OpError{
			Code:    "restore_verification_failed",
			Message: fmt.Sprintf("failed to query system_identifier on restored cluster: %v", scanErr),
		}
		return report, report.Error
	}
	report.VerifiedSystemIdentifier = strings.TrimSpace(restoredSysID)

	if report.VerifiedSystemIdentifier != facts.Postgres.SystemIdentifier {
		report.Error = &domain.OpError{
			Code:    "restore_identity_mismatch",
			Message: fmt.Sprintf("restored system_identifier mismatch (%s != %s)", report.VerifiedSystemIdentifier, facts.Postgres.SystemIdentifier),
		}
		return report, report.Error
	}

	var dbCount int
	if scanErr := conn.QueryRow(verifyCtx, "SELECT count(*) FROM pg_database;").Scan(&dbCount); scanErr == nil {
		report.DatabaseCount = dbCount
	}

	// 9. Stop verification cluster cleanly. Stop MUST succeed before report.Status = "success"!
	var stopRes exec.CommandResult
	var stopErr error
	if os.Geteuid() == 0 {
		stopRes, stopErr = m.Runner.Run(ctx, "runuser", "-u", "postgres", "--", pgCtlBin, "-D", cleanTarget, "stop", "-m", "immediate")
	} else {
		stopRes, stopErr = m.Runner.Run(ctx, pgCtlBin, "-D", cleanTarget, "stop", "-m", "immediate")
	}

	if stopErr != nil || stopRes.ExitCode != 0 {
		errMsg := strings.TrimSpace(string(stopRes.Stderr))
		if errMsg == "" {
			errMsg = strings.TrimSpace(string(stopRes.Stdout))
		}
		report.Error = &domain.OpError{
			Code:    "restore_verification_failed",
			Message: fmt.Sprintf("failed to stop verification cluster (code %d): %s", stopRes.ExitCode, errMsg),
		}
		return report, report.Error
	}
	stopProven = true

	duration := time.Since(startTime)
	report.DurationSeconds = int64(duration.Seconds())
	if report.DurationSeconds == 0 {
		report.DurationSeconds = 1
	}
	report.FinishedAt = time.Now().UTC()
	report.Status = "success"

	return report, nil
}

func validateTargetPath(targetPath string, pgFacts domain.PostgresFacts) (string, *domain.OpError) {
	clean := filepath.Clean(targetPath)
	if !filepath.IsAbs(clean) {
		return "", &domain.OpError{
			Code:    "unsafe_target_path",
			Message: fmt.Sprintf("target path %q must be an absolute path", targetPath),
		}
	}

	// Strict character whitelist to prevent option/shell injection into pg_ctl -o
	for _, r := range clean {
		if !isSafeTargetChar(r) {
			return "", &domain.OpError{
				Code:    "unsafe_target_path",
				Message: fmt.Sprintf("target path %q contains disallowed character %q; path must contain only alphanumeric characters, forward slashes, dots, underscores, and hyphens", targetPath, r),
			}
		}
	}

	systemDirs := []string{
		"/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var",
		"/root", "/home", "/dev", "/proc", "/sys", "/run", "/boot", "/tmp",
		"/private", "/private/var", "/private/etc", "/private/tmp",
	}
	for _, sys := range systemDirs {
		if clean == sys {
			return "", &domain.OpError{
				Code:    "unsafe_target_path",
				Message: fmt.Sprintf("target path %q cannot be system directory %s", clean, sys),
			}
		}
	}

	// Live cluster lexical containment checks (evaluated before filesystem lookups)
	if pgFacts.DataDirectory != "" {
		liveData := filepath.Clean(pgFacts.DataDirectory)
		if clean == liveData {
			return "", &domain.OpError{
				Code:    "unsafe_target_path",
				Message: fmt.Sprintf("target path %q matches active PostgreSQL DataDirectory %s", targetPath, liveData),
			}
		}
		if strings.HasPrefix(clean, liveData+string(filepath.Separator)) {
			return "", &domain.OpError{
				Code:    "unsafe_target_path",
				Message: fmt.Sprintf("target path %q is located inside active PostgreSQL DataDirectory %s", targetPath, liveData),
			}
		}
		if strings.HasPrefix(liveData, clean+string(filepath.Separator)) {
			return "", &domain.OpError{
				Code:    "unsafe_target_path",
				Message: fmt.Sprintf("target path %q is an ancestor of active PostgreSQL DataDirectory %s", targetPath, liveData),
			}
		}
	}

	if pgFacts.SocketDirectory != "" {
		liveSock := filepath.Clean(pgFacts.SocketDirectory)
		if clean == liveSock {
			return "", &domain.OpError{
				Code:    "unsafe_target_path",
				Message: fmt.Sprintf("target path %q matches active PostgreSQL SocketDirectory %s", targetPath, liveSock),
			}
		}
	}

	// Target itself MUST NOT exist (even as a broken symlink)
	if _, lErr := os.Lstat(clean); lErr == nil {
		return "", &domain.OpError{
			Code:    "target_already_exists",
			Message: fmt.Sprintf("target path %s already exists; pgsafe requires a non-existent target path to ensure safe ownership and cleanup lifecycle", clean),
		}
	}

	// Parent directory must exist
	parentDir := filepath.Dir(clean)
	pFi, pErr := os.Stat(parentDir)
	if pErr != nil || !pFi.IsDir() {
		return "", &domain.OpError{
			Code:    "target_parent_missing",
			Message: fmt.Sprintf("parent directory %s does not exist or is not a directory", parentDir),
		}
	}

	// Resolve canonical realpath of parent directory to prevent symlink escapes
	realParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return "", &domain.OpError{
			Code:    "unsafe_target_path",
			Message: fmt.Sprintf("failed to resolve parent directory %s: %v", parentDir, err),
		}
	}
	realTarget := filepath.Join(realParent, filepath.Base(clean))

	for _, sys := range systemDirs {
		if realTarget == sys {
			return "", &domain.OpError{
				Code:    "unsafe_target_path",
				Message: fmt.Sprintf("target path %q resolves to system directory %s", clean, sys),
			}
		}
	}

	// Live cluster canonical realpath containment checks
	if pgFacts.DataDirectory != "" {
		liveData := filepath.Clean(pgFacts.DataDirectory)
		realLiveData, err := filepath.EvalSymlinks(liveData)
		if err != nil {
			realLiveData = liveData
		}
		for _, ld := range []string{liveData, realLiveData} {
			if ld == "" {
				continue
			}
			if realTarget == ld {
				return "", &domain.OpError{
					Code:    "unsafe_target_path",
					Message: fmt.Sprintf("target path %q matches active PostgreSQL DataDirectory %s", targetPath, ld),
				}
			}
			if strings.HasPrefix(realTarget, ld+string(filepath.Separator)) {
				return "", &domain.OpError{
					Code:    "unsafe_target_path",
					Message: fmt.Sprintf("target path %q is located inside active PostgreSQL DataDirectory %s", targetPath, ld),
				}
			}
			if strings.HasPrefix(ld, realTarget+string(filepath.Separator)) {
				return "", &domain.OpError{
					Code:    "unsafe_target_path",
					Message: fmt.Sprintf("target path %q is an ancestor of active PostgreSQL DataDirectory %s", targetPath, ld),
				}
			}
		}
	}

	if pgFacts.SocketDirectory != "" {
		liveSock := filepath.Clean(pgFacts.SocketDirectory)
		realLiveSock, err := filepath.EvalSymlinks(liveSock)
		if err != nil {
			realLiveSock = liveSock
		}
		for _, ls := range []string{liveSock, realLiveSock} {
			if ls != "" && realTarget == ls {
				return "", &domain.OpError{
					Code:    "unsafe_target_path",
					Message: fmt.Sprintf("target path %q matches active PostgreSQL SocketDirectory %s", targetPath, ls),
				}
			}
		}
	}

	return clean, nil
}

// FindFreePort searches for an available local TCP port starting at preferred.
func FindFreePort(preferred int) (int, error) {
	for p := preferred; p < preferred+100; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = ln.Close()
			return p, nil
		}
	}
	return 0, errors.New("no free port available")
}

func isSafeTargetChar(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '/' || r == '_' || r == '-' || r == '.'
}

// IsSafeRestoreCommandChar validates characters within postgresql.auto.conf restore_command.
func IsSafeRestoreCommandChar(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '/' || r == '_' || r == '-' || r == '.' ||
		r == '%' || r == '=' || r == ' ' || r == '"' || r == '\''
}

// InspectAndValidateBackup inspects authoritative pgBackRest repository metadata for a selected backup.
// It verifies:
// - exact stanza exists and is healthy (status.code == 0)
// - exact selected backup exists in repository metadata
// - backup references a valid database generation (database.id > 0)
// - referenced DB generation exists in stanza.db[]
// - referenced generation system_identifier matches expectedSystemID
// - if checkZeroTablespaces is true, verifies len(tablespace) == 0, failing with tablespaceErrCode if present
func InspectAndValidateBackup(
	ctx context.Context,
	runner exec.CommandRunner,
	stanza, selectedBackup, expectedSystemID string,
	checkZeroTablespaces bool,
	tablespaceErrCode string,
) (*pgbackrest.BackupInfo, *domain.OpError) {
	infoArgs := []string{"pgbackrest", "--stanza=" + stanza, "--set=" + selectedBackup, "--output=json", "info"}
	var infoRes exec.CommandResult
	var err error
	if os.Geteuid() == 0 {
		cmdArgs := append([]string{"runuser", "-u", "postgres", "--"}, infoArgs...)
		infoRes, err = runner.Run(ctx, cmdArgs[0], cmdArgs[1:]...)
	} else {
		infoRes, err = runner.Run(ctx, infoArgs[0], infoArgs[1:]...)
	}

	if err != nil || infoRes.ExitCode != 0 {
		errMsg := strings.TrimSpace(string(infoRes.Stderr))
		if errMsg == "" {
			errMsg = strings.TrimSpace(string(infoRes.Stdout))
		}
		return nil, &domain.OpError{
			Code:    "backup_inspection_failed",
			Message: fmt.Sprintf("failed to inspect backup %s metadata (code %d): %s", selectedBackup, infoRes.ExitCode, errMsg),
		}
	}

	var stanzaInfoList []pgbackrest.StanzaInfo
	if jsonErr := json.Unmarshal(infoRes.Stdout, &stanzaInfoList); jsonErr != nil || len(stanzaInfoList) == 0 {
		return nil, &domain.OpError{
			Code:    "backup_inspection_failed",
			Message: fmt.Sprintf("pgbackrest info returned empty or invalid metadata for stanza %s", stanza),
		}
	}

	var matchedStanza *pgbackrest.StanzaInfo
	for i := range stanzaInfoList {
		if stanzaInfoList[i].Name == stanza {
			matchedStanza = &stanzaInfoList[i]
			break
		}
	}

	if matchedStanza == nil {
		return nil, &domain.OpError{
			Code:    domain.ErrCodeTargetClusterMismatch,
			Message: fmt.Sprintf("exact stanza %q not found in pgbackrest repository metadata", stanza),
		}
	}

	if matchedStanza.Status.Code != 0 {
		return nil, &domain.OpError{
			Code:    "stanza_status_unhealthy",
			Message: fmt.Sprintf("pgbackrest stanza %s status is unhealthy: %s (code %d)", stanza, matchedStanza.Status.Message, matchedStanza.Status.Code),
		}
	}

	var matchedBackup *pgbackrest.BackupInfo
	for i := range matchedStanza.Backup {
		if matchedStanza.Backup[i].Label == selectedBackup {
			matchedBackup = &matchedStanza.Backup[i]
			break
		}
	}
	if matchedBackup == nil {
		return nil, &domain.OpError{
			Code:    "backup_not_found",
			Message: fmt.Sprintf("backup %s not found in pgbackrest stanza %s metadata", selectedBackup, stanza),
		}
	}

	if matchedBackup.Database.ID <= 0 {
		return nil, &domain.OpError{
			Code:    domain.ErrCodeTargetClusterMismatch,
			Message: fmt.Sprintf("backup %s metadata is missing database generation reference (database.id <= 0)", selectedBackup),
		}
	}

	var referencedDB *pgbackrest.DBInfo
	for i := range matchedStanza.DB {
		if matchedStanza.DB[i].ID == matchedBackup.Database.ID {
			referencedDB = &matchedStanza.DB[i]
			break
		}
	}
	if referencedDB == nil {
		return nil, &domain.OpError{
			Code:    domain.ErrCodeTargetClusterMismatch,
			Message: fmt.Sprintf("backup %s references database generation %d which is not found in stanza %s", selectedBackup, matchedBackup.Database.ID, stanza),
		}
	}

	if referencedDB.SystemID.String() != expectedSystemID {
		return nil, &domain.OpError{
			Code:    domain.ErrCodeTargetClusterMismatch,
			Message: fmt.Sprintf("backup %s belongs to database generation %d (system_identifier %s) which does not match active cluster %s", selectedBackup, referencedDB.ID, referencedDB.SystemID.String(), expectedSystemID),
		}
	}

	if checkZeroTablespaces && len(matchedBackup.Tablespace) > 0 {
		var tsNames []string
		for _, ts := range matchedBackup.Tablespace {
			tsNames = append(tsNames, fmt.Sprintf("%s (%s)", ts.Name, ts.Destination))
		}
		errCode := tablespaceErrCode
		if errCode == "" {
			errCode = "restore_tablespaces_unsupported"
		}
		return nil, &domain.OpError{
			Code:    errCode,
			Message: fmt.Sprintf("backup %s contains user tablespace(s) %s; user tablespaces are unsupported in v0.1 to guarantee zero mutation of original tablespace locations", selectedBackup, strings.Join(tsNames, ", ")),
		}
	}

	return matchedBackup, nil
}

// WriteVerificationConfigs writes dedicated, strictly isolated configuration files for a test/verification cluster.
func WriteVerificationConfigs(targetDir string, port int, runner exec.CommandRunner) (confPath, hbaPath, identPath, logPath string, err error) {
	verifyConfPath := filepath.Join(targetDir, "pgsafe-verification.conf")
	verifyHbaPath := filepath.Join(targetDir, "pgsafe-verification-hba.conf")
	verifyIdentPath := filepath.Join(targetDir, "pgsafe-verification-ident.conf")
	logPath = filepath.Join(targetDir, "postgresql.log")

	verifyConfContent := fmt.Sprintf(
		"# Dedicated pgsafe verification configuration\n"+
			"listen_addresses = ''\n"+
			"archive_mode = off\n"+
			"port = %d\n"+
			"unix_socket_directories = '%s'\n"+
			"data_directory = '%s'\n"+
			"hba_file = '%s'\n"+
			"ident_file = '%s'\n",
		port,
		targetDir,
		targetDir,
		verifyHbaPath,
		verifyIdentPath,
	)

	if err := os.WriteFile(verifyConfPath, []byte(verifyConfContent), 0600); err != nil {
		return "", "", "", "", fmt.Errorf("failed to write verification config: %w", err)
	}
	if err := os.WriteFile(verifyHbaPath, []byte("local all all trust\nhost all all 127.0.0.1/32 trust\n"), 0600); err != nil {
		return "", "", "", "", fmt.Errorf("failed to write verification hba: %w", err)
	}
	if err := os.WriteFile(verifyIdentPath, []byte(""), 0600); err != nil {
		return "", "", "", "", fmt.Errorf("failed to write verification ident: %w", err)
	}

	if os.Geteuid() == 0 && runner != nil {
		res, runErr := runner.Run(context.Background(), "chown", "postgres:postgres", verifyConfPath, verifyHbaPath, verifyIdentPath)
		if runErr != nil || res.ExitCode != 0 {
			return "", "", "", "", fmt.Errorf("failed to chown verification configs to postgres (code %d): %w", res.ExitCode, runErr)
		}
	}

	return verifyConfPath, verifyHbaPath, verifyIdentPath, logPath, nil
}
