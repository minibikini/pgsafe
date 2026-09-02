package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/health"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type ExecuteOptions struct {
	DryRun bool
}

type Executor struct {
	Runner     exec.CommandRunner
	Discoverer discovery.Discoverer
	Evaluator  health.Evaluator
	Connector  postgres.Connector
	EnvGetter  func(string) string
}

func NewExecutor(runner exec.CommandRunner) *Executor {
	return &Executor{
		Runner:     runner,
		Discoverer: discovery.NewDiscoverer(runner),
		Evaluator:  health.DefaultEvaluator{},
		Connector:  postgres.DefaultConnector,
		EnvGetter:  os.Getenv,
	}
}

func (e *Executor) Execute(ctx context.Context, doc domain.PlanDocument, opts ExecuteOptions) (ApplyReport, error) {
	planID := CalculatePlanID(doc)
	report := ApplyReport{
		SchemaVersion:       1,
		PlanID:              planID,
		AppliedAt:           time.Now().UTC(),
		Status:              ApplyStatusConverged,
		MutationStarted:     false,
		TargetCluster:       doc.TargetCluster,
		ConfigurationStatus: "diverged",
		RecoveryStatus:      domain.RecoveryUnsafe,
	}

	// 1. Schema & Untrusted Input Validation
	if err := ValidatePlanDocument(doc); err != nil {
		report.Status = ApplyStatusBlocked
		if appErr, ok := err.(*ApplyError); ok {
			report.Error = appErr
		} else {
			report.Error = &ApplyError{Code: "validation_failed", Message: err.Error()}
		}
		return report, report.Error
	}

	// 2. Re-discover target cluster and prove identity
	facts, err := e.Discoverer.Discover(ctx)
	if err != nil {
		report.Status = ApplyStatusBlocked
		report.Error = &ApplyError{
			Code:    "target_discovery_failed",
			Message: fmt.Sprintf("failed to re-discover PostgreSQL target: %v", err),
		}
		return report, report.Error
	}

	if facts.Postgres.SystemIdentifier != doc.TargetCluster.SystemIdentifier {
		report.Status = ApplyStatusBlocked
		report.Error = &ApplyError{
			Code:    "target_cluster_mismatch",
			Message: fmt.Sprintf("target PostgreSQL system_identifier changed: expected %s, found %s", doc.TargetCluster.SystemIdentifier, facts.Postgres.SystemIdentifier),
		}
		return report, report.Error
	}

	if facts.Postgres.ClusterName != doc.TargetCluster.ClusterName || facts.Postgres.ServiceUnit != doc.TargetCluster.ServiceUnit {
		report.Status = ApplyStatusBlocked
		report.Error = &ApplyError{
			Code:    "target_cluster_mismatch",
			Message: fmt.Sprintf("target cluster identity changed: %s (%s)", facts.Postgres.ClusterName, facts.Postgres.ServiceUnit),
		}
		return report, report.Error
	}

	// 3. Global Preflight across all operations (detect any conflict before starting mutations)
	for _, op := range doc.Operations {
		st, conflictMsg := e.evaluatePrecondition(op)
		if st == PreconditionConflict {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("preflight check failed on operation %s: %s", op.ID, conflictMsg),
			}
			return report, report.Error
		}
	}

	// If dry-run requested, stop here with success
	if opts.DryRun {
		report.Status = ApplyStatusConverged
		report.ConfigurationStatus = "converged"
		return report, nil
	}

	// 4. Canonical Phase Ordering Execution
	orderedOps := sortOperationsCanonical(doc.Operations)
	opResults := make(map[string]OperationResult)
	for _, op := range doc.Operations {
		opResults[op.ID] = OperationResult{
			ID:     op.ID,
			Kind:   op.Kind,
			Status: OpStatusNotRun,
		}
	}

	envGetter := e.EnvGetter
	if envGetter == nil {
		envGetter = os.Getenv
	}

	var hasDaemonReloaded bool

	for _, op := range orderedOps {
		// Re-evaluate CAS immediately before mutation
		st, conflictMsg := e.evaluatePrecondition(op)
		if st == PreconditionConflict {
			report.Status = ApplyStatusPartial
			res := opResults[op.ID]
			res.Status = OpStatusFailed
			res.Error = &ApplyError{
				Code:    "stale_plan_mutation_conflict",
				Message: fmt.Sprintf("immediate CAS conflict on %s: %s", op.ID, conflictMsg),
			}
			opResults[op.ID] = res
			report.Error = res.Error
			break
		}

		if st == PreconditionAlreadySatisfied {
			res := opResults[op.ID]
			res.Status = OpStatusAlreadySatisfied
			opResults[op.ID] = res
			continue
		}

		// Mutation begins
		report.MutationStarted = true

		opErr := e.executeOperation(ctx, op, doc.TargetCluster, envGetter)
		if opErr != nil {
			report.Status = ApplyStatusPartial
			report.ConfigurationStatus = "diverged"
			res := opResults[op.ID]
			res.Status = OpStatusFailed
			res.Error = opErr
			opResults[op.ID] = res
			report.Error = opErr
			break
		}

		res := opResults[op.ID]
		res.Status = OpStatusApplied
		opResults[op.ID] = res

		if op.Kind == domain.OpSystemdUnitWrite {
			hasDaemonReloaded = false
		}
	}

	// Reload systemd daemon if units were written
	if report.MutationStarted && !hasDaemonReloaded {
		_, _ = e.Runner.Run(ctx, "systemctl", "daemon-reload")
	}

	// Enable and start timers if written
	for _, op := range orderedOps {
		if op.Kind == domain.OpSystemdUnitWrite && op.Systemd != nil && op.Systemd.UnitType == "timer" {
			if res := opResults[op.ID]; res.Status == OpStatusApplied || res.Status == OpStatusAlreadySatisfied {
				_, _ = e.Runner.Run(ctx, "systemctl", "enable", "--now", op.Systemd.UnitName)
			}
		}
	}

	// Populate results in document order
	var resultsList []OperationResult
	for _, op := range doc.Operations {
		resultsList = append(resultsList, opResults[op.ID])
	}
	report.Operations = resultsList

	if report.Error != nil {
		report.Status = ApplyStatusPartial
		report.ConfigurationStatus = "diverged"
		return report, report.Error
	}

	// 5. Post-apply discovery and convergence verification
	postFacts, postErr := e.Discoverer.Discover(ctx)
	if postErr != nil {
		report.Status = ApplyStatusPartial
		report.ConfigurationStatus = "diverged"
		report.Error = &ApplyError{
			Code:    "discovery_failed",
			Message: fmt.Sprintf("post-apply discovery failed: %v", postErr),
		}
		return report, report.Error
	}

	eval := e.Evaluator
	if eval == nil {
		eval = health.NewEvaluator()
	}
	recReport := eval.Evaluate(postFacts)
	report.RecoveryStatus = recReport.Status

	// Verify exact 3 settings and their sourcefile ownership in 99-pgsafe.conf
	expectedPgConfPath := fmt.Sprintf("/etc/postgresql/%d/%s/conf.d/99-pgsafe.conf", doc.TargetCluster.MajorVersion, doc.TargetCluster.ClusterName)

	expectedValues := map[string]string{
		"wal_level":       "replica",
		"archive_mode":    "on",
		"archive_command": fmt.Sprintf("pgbackrest --stanza=%s archive-push %%p", doc.TargetCluster.ClusterName),
	}
	for _, op := range doc.Operations {
		if op.Kind == domain.OpPostgresConfigWrite && op.PostgresConfig != nil {
			for _, s := range op.PostgresConfig.Settings {
				expectedValues[s.Name] = strings.Trim(strings.TrimSpace(s.After), "'\"")
			}
		}
	}

	for _, name := range []string{"wal_level", "archive_mode", "archive_command"} {
		src, ok := postFacts.Postgres.SettingSources[name]
		if !ok {
			report.Status = ApplyStatusPartial
			report.ConfigurationStatus = "diverged"
			report.Error = &ApplyError{
				Code:    "postgres_config_verification_failed",
				Message: fmt.Sprintf("post-apply verification failed: setting %s is missing from pg_settings", name),
			}
			return report, report.Error
		}

		if src.SourceFile != expectedPgConfPath {
			report.Status = ApplyStatusPartial
			report.ConfigurationStatus = "diverged"
			report.Error = &ApplyError{
				Code:    "postgres_setting_shadowed",
				Message: fmt.Sprintf("effective setting %s is controlled by %q, not %q", name, src.SourceFile, expectedPgConfPath),
			}
			return report, report.Error
		}

		// Exact effective value verification
		expVal := expectedValues[name]
		actualVal := strings.Trim(strings.TrimSpace(src.Value), "'\"")
		switch name {
		case "wal_level":
			if actualVal != "replica" && actualVal != "logical" {
				report.Status = ApplyStatusPartial
				report.ConfigurationStatus = "diverged"
				report.Error = &ApplyError{
					Code:    "postgres_setting_value_mismatch",
					Message: fmt.Sprintf("effective setting wal_level is %q, expected replica or logical", actualVal),
				}
				return report, report.Error
			}
		case "archive_mode":
			if actualVal != "on" && actualVal != "always" {
				report.Status = ApplyStatusPartial
				report.ConfigurationStatus = "diverged"
				report.Error = &ApplyError{
					Code:    "postgres_setting_value_mismatch",
					Message: fmt.Sprintf("effective setting archive_mode is %q, expected on or always", actualVal),
				}
				return report, report.Error
			}
		case "archive_command":
			if actualVal != expVal {
				report.Status = ApplyStatusPartial
				report.ConfigurationStatus = "diverged"
				report.Error = &ApplyError{
					Code:    "postgres_setting_value_mismatch",
					Message: fmt.Sprintf("effective setting archive_command is %q, expected %q", actualVal, expVal),
				}
				return report, report.Error
			}
		}
	}

	report.Status = ApplyStatusConverged
	report.ConfigurationStatus = "converged"
	return report, nil
}

func (e *Executor) evaluatePrecondition(op domain.Operation) (PreconditionState, string) {
	switch op.Kind {
	case domain.OpPackageInstall:
		res, err := e.Runner.Run(context.Background(), "dpkg", "-s", op.Package.Name)
		if err == nil && res.ExitCode == 0 && strings.Contains(string(res.Stdout), "Status: install ok installed") {
			return PreconditionAlreadySatisfied, ""
		}
		return PreconditionPending, ""

	case domain.OpFileWrite:
		return CheckFilePrecondition(op.File.Path, op.File.Content, op.File.ExpectedHash, op.File.MustNotExist)

	case domain.OpPostgresConfigWrite:
		return CheckFilePrecondition(op.PostgresConfig.Path, op.PostgresConfig.Content, op.PostgresConfig.ExpectedHash, op.PostgresConfig.MustNotExist)

	case domain.OpSecretMaterialize:
		envGetter := e.EnvGetter
		if envGetter == nil {
			envGetter = os.Getenv
		}
		var keyVal, secVal string
		for _, b := range op.SecretMaterialize.Bindings {
			val := envGetter(b.SourceEnv)
			if val == "" {
				return PreconditionConflict, fmt.Sprintf("source environment variable %s is empty", b.SourceEnv)
			}
			if HashString(val) != b.SourceFingerprint {
				return PreconditionConflict, fmt.Sprintf("source environment variable %s rotated (fingerprint mismatch)", b.SourceEnv)
			}
			if b.TargetKey == "repo1-s3-key" {
				keyVal = val
			}
			if b.TargetKey == "repo1-s3-key-secret" {
				secVal = val
			}
		}
		desiredContent := fmt.Sprintf("[global]\nrepo1-s3-key=%s\nrepo1-s3-key-secret=%s\n", keyVal, secVal)
		return CheckFilePrecondition(op.SecretMaterialize.Path, desiredContent, op.SecretMaterialize.ExpectedHash, op.SecretMaterialize.MustNotExist)

	case domain.OpSecretRemove:
		return CheckSecretRemovePrecondition(op.SecretRemove.Path, op.SecretRemove.ExpectedHash)

	case domain.OpStanzaCreate:
		res, err := e.Runner.Run(context.Background(), "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+op.Stanza.Stanza, "info", "--output=json")
		if err == nil && res.ExitCode == 0 {
			if strings.Contains(string(res.Stdout), op.Stanza.TargetSystemIdentifier) {
				return PreconditionAlreadySatisfied, ""
			}
		}
		return PreconditionPending, ""

	case domain.OpSystemdUnitWrite:
		targetPath := "/etc/systemd/system/" + op.Systemd.UnitName
		return CheckFilePrecondition(targetPath, op.Systemd.Content, op.Systemd.ExpectedHash, op.Systemd.MustNotExist)

	case domain.OpServiceRestart, domain.OpServiceReload:
		// Service actions are stateful transitions
		return PreconditionPending, ""

	default:
		return PreconditionPending, ""
	}
}

func (e *Executor) executeOperation(ctx context.Context, op domain.Operation, target domain.ClusterIdentifier, envGetter func(string) string) *ApplyError {
	switch op.Kind {
	case domain.OpPackageInstall:
		res, err := e.Runner.Run(ctx, "apt-get", "install", "-y", "--no-install-recommends", op.Package.Name)
		if err != nil || res.ExitCode != 0 {
			return &ApplyError{
				Code:    "package_install_failed",
				Message: fmt.Sprintf("apt-get install %s failed (code %d)", op.Package.Name, res.ExitCode),
				Detail:  string(res.Stderr),
			}
		}

	case domain.OpFileWrite:
		if err := AtomicWriteFile(op.File.Path, op.File.Content, 0640, op.File.Owner, op.File.Group); err != nil {
			return &ApplyError{
				Code:    "file_write_failed",
				Message: fmt.Sprintf("failed writing file %s", op.File.Path),
				Detail:  err.Error(),
			}
		}

	case domain.OpPostgresConfigWrite:
		targetPath := op.PostgresConfig.Path

		// Safe Rollback: Capture exact previous file state before ANY mutation
		snapshot, snapErr := SnapshotFile(targetPath)
		if snapErr != nil {
			return &ApplyError{
				Code:    "postgres_config_snapshot_failed",
				Message: fmt.Sprintf("failed snapshotting %s before mutation: %v", targetPath, snapErr),
			}
		}

		if err := AtomicWriteFile(targetPath, op.PostgresConfig.Content, 0640, op.PostgresConfig.Owner, op.PostgresConfig.Group); err != nil {
			return &ApplyError{
				Code:    "postgres_config_write_failed",
				Message: fmt.Sprintf("failed writing postgres config %s", targetPath),
				Detail:  err.Error(),
			}
		}

		if checkErr := e.verifyFileSettingsPreRestart(ctx, target, op.PostgresConfig); checkErr != nil {
			// Rollback to exact previous state (bytes, perms, UID, GID)
			if restoreErr := RestoreSnapshot(targetPath, snapshot); restoreErr != nil {
				return &ApplyError{
					Code:    "postgres_config_rollback_failed",
					Message: fmt.Sprintf("validation failed (%s: %s) AND rollback failed: %v", checkErr.Code, checkErr.Message, restoreErr),
					Detail:  restoreErr.Error(),
				}
			}
			return checkErr
		}

	case domain.OpSecretMaterialize:
		var keyVal, secVal string
		for _, b := range op.SecretMaterialize.Bindings {
			val := envGetter(b.SourceEnv)
			if val == "" {
				return &ApplyError{Code: "secret_source_unavailable", Message: fmt.Sprintf("env %s is empty", b.SourceEnv)}
			}
			if HashString(val) != b.SourceFingerprint {
				return &ApplyError{Code: "stale_plan_secret_rotated", Message: fmt.Sprintf("env %s rotated", b.SourceEnv)}
			}
			if b.TargetKey == "repo1-s3-key" {
				keyVal = val
			}
			if b.TargetKey == "repo1-s3-key-secret" {
				secVal = val
			}
		}
		canonical := fmt.Sprintf("[global]\nrepo1-s3-key=%s\nrepo1-s3-key-secret=%s\n", keyVal, secVal)
		if err := AtomicWriteFile(op.SecretMaterialize.Path, canonical, 0640, op.SecretMaterialize.Owner, op.SecretMaterialize.Group); err != nil {
			return &ApplyError{
				Code:    "secret_materialize_failed",
				Message: fmt.Sprintf("failed materializing secrets %s", op.SecretMaterialize.Path),
				Detail:  err.Error(),
			}
		}

	case domain.OpSecretRemove:
		if err := os.Remove(op.SecretRemove.Path); err != nil && !os.IsNotExist(err) {
			return &ApplyError{
				Code:    "secret_remove_failed",
				Message: fmt.Sprintf("failed removing secrets file %s", op.SecretRemove.Path),
				Detail:  err.Error(),
			}
		}

	case domain.OpServiceRestart:
		res, err := e.Runner.Run(ctx, "systemctl", "restart", op.Service.ServiceName)
		if err != nil || res.ExitCode != 0 {
			// Capture journal output for diagnostics
			jRes, _ := e.Runner.Run(ctx, "journalctl", "-u", op.Service.ServiceName, "-n", "30", "--no-pager")
			return &ApplyError{
				Code:    "service_restart_failed",
				Message: fmt.Sprintf("systemctl restart %s failed (code %d)", op.Service.ServiceName, res.ExitCode),
				Detail:  string(jRes.Stdout),
			}
		}

	case domain.OpServiceReload:
		res, err := e.Runner.Run(ctx, "systemctl", "reload", op.Service.ServiceName)
		if err != nil || res.ExitCode != 0 {
			jRes, _ := e.Runner.Run(ctx, "journalctl", "-u", op.Service.ServiceName, "-n", "30", "--no-pager")
			return &ApplyError{
				Code:    "service_reload_failed",
				Message: fmt.Sprintf("systemctl reload %s failed (code %d)", op.Service.ServiceName, res.ExitCode),
				Detail:  string(jRes.Stdout),
			}
		}

	case domain.OpStanzaCreate:
		res, err := e.Runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+op.Stanza.Stanza, "stanza-create")
		if err != nil || res.ExitCode != 0 {
			return &ApplyError{
				Code:    "stanza_create_failed",
				Message: fmt.Sprintf("pgbackrest stanza-create for %s failed", op.Stanza.Stanza),
				Detail:  string(res.Stderr),
			}
		}

	case domain.OpSystemdUnitWrite:
		targetPath := "/etc/systemd/system/" + op.Systemd.UnitName
		if err := AtomicWriteFile(targetPath, op.Systemd.Content, 0644, "root", "root"); err != nil {
			return &ApplyError{
				Code:    "systemd_unit_write_failed",
				Message: fmt.Sprintf("failed writing systemd unit %s", targetPath),
				Detail:  err.Error(),
			}
		}

	default:
		return &ApplyError{
			Code:    "unsupported_operation",
			Message: fmt.Sprintf("unsupported operation kind %s", op.Kind),
		}
	}

	return nil
}

func sortOperationsCanonical(ops []domain.Operation) []domain.Operation {
	// Canonical Phase Ordering:
	// 1: Packages
	// 2: Config Files & Secrets
	// 3: Postgres Config
	// 4: Service Restart / Reload
	// 5: Stanza Create
	// 6: Systemd Units & Timers
	priority := func(k domain.OperationKind) int {
		switch k {
		case domain.OpPackageInstall:
			return 10
		case domain.OpFileWrite:
			return 20
		case domain.OpSecretMaterialize:
			return 21
		case domain.OpSecretRemove:
			return 22
		case domain.OpPostgresConfigWrite:
			return 30
		case domain.OpServiceRestart:
			return 40
		case domain.OpServiceReload:
			return 41
		case domain.OpStanzaCreate:
			return 50
		case domain.OpSystemdUnitWrite:
			return 60
		default:
			return 100
		}
	}

	sorted := make([]domain.Operation, len(ops))
	copy(sorted, ops)

	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if priority(sorted[i].Kind) > priority(sorted[j].Kind) {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}

	return sorted
}

func (e *Executor) fetchFileSettings(ctx context.Context, target domain.ClusterIdentifier) ([]postgres.FileSettingEntry, error) {
	// If custom Connector provided (e.g. unit tests with mock connector):
	if e.Connector != nil {
		connStr := fmt.Sprintf("host=%s port=%d user=%s dbname=postgres sslmode=disable", target.SocketDirectory, target.Port, target.ClusterUser)
		connCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		conn, err := e.Connector(connCtx, connStr)
		if err == nil && conn != nil {
			defer func() {
				_ = conn.Close(ctx)
			}()
			rows, qErr := conn.Query(ctx, postgres.QueryFileSettings)
			if qErr != nil {
				return nil, fmt.Errorf("QueryFileSettings failed: %w", qErr)
			}
			defer rows.Close()
			var entries []postgres.FileSettingEntry
			for rows.Next() {
				var entry postgres.FileSettingEntry
				if scanErr := rows.Scan(&entry.Name, &entry.Setting, &entry.SourceFile, &entry.Error, &entry.SeqNo, &entry.Applied); scanErr != nil {
					return nil, fmt.Errorf("scan failed: %w", scanErr)
				}
				entries = append(entries, entry)
			}
			if err := rows.Err(); err != nil {
				return nil, fmt.Errorf("rows iteration error: %w", err)
			}
			return entries, nil
		}
	}

	// If running as root on Linux with runner available, run privilege-separated helper
	if os.Geteuid() == 0 && e.Runner != nil && target.SocketDirectory != "" && target.Port > 0 {
		clusterUser := target.ClusterUser
		if clusterUser == "" {
			clusterUser = "postgres"
		}
		selfExe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("failed getting executable path: %w", err)
		}
		res, err := e.Runner.Run(ctx, "runuser", "-u", clusterUser, "--", selfExe, "__validate-file-settings", "--socket", target.SocketDirectory, "--port", strconv.Itoa(target.Port))
		if err != nil || res.ExitCode != 0 {
			errMsg := string(res.Stderr)
			if errMsg == "" {
				errMsg = string(res.Stdout)
			}
			return nil, fmt.Errorf("runuser validation helper failed (code %d): %s", res.ExitCode, errMsg)
		}
		var entries []postgres.FileSettingEntry
		if err := json.Unmarshal(res.Stdout, &entries); err != nil {
			return nil, fmt.Errorf("failed decoding validation helper output: %w", err)
		}
		return entries, nil
	}

	// Non-root direct execution with exact target
	return postgres.FetchFileSettings(ctx, target.SocketDirectory, target.Port)
}

func (e *Executor) verifyFileSettingsPreRestart(ctx context.Context, target domain.ClusterIdentifier, cfg *domain.PostgresConfigOperation) *ApplyError {
	expectedPath := cfg.Path
	entries, err := e.fetchFileSettings(ctx, target)
	if err != nil {
		return &ApplyError{
			Code:    "postgres_config_validation_failed",
			Message: fmt.Sprintf("failed querying pg_file_settings before restart: %v", err),
		}
	}

	// 1. Check for ANY syntax/configuration error across all configuration files
	for _, entry := range entries {
		if entry.Error != "" {
			return &ApplyError{
				Code:    "postgres_setting_error",
				Message: fmt.Sprintf("syntax error in PostgreSQL configuration file %s (seqno %d): %s", entry.SourceFile, entry.SeqNo, entry.Error),
			}
		}
	}

	// 2. Track latest entry per managed setting by seqno
	latestPerParam := make(map[string]postgres.FileSettingEntry)
	for _, entry := range entries {
		if entry.Name == "wal_level" || entry.Name == "archive_mode" || entry.Name == "archive_command" {
			latestPerParam[entry.Name] = entry
		}
	}

	// 3. Ensure ALL 3 managed settings are present, owned by expectedPath, and have exact desired parsed values
	expectedValues := make(map[string]string)
	for _, s := range cfg.Settings {
		expectedValues[s.Name] = strings.Trim(strings.TrimSpace(s.After), "'\"")
	}

	for _, name := range []string{"wal_level", "archive_mode", "archive_command"} {
		entry, ok := latestPerParam[name]
		if !ok {
			return &ApplyError{
				Code:    "postgres_config_validation_failed",
				Message: fmt.Sprintf("managed setting %s is missing from pg_file_settings", name),
			}
		}
		if entry.SourceFile != expectedPath {
			return &ApplyError{
				Code:    "postgres_setting_shadowed",
				Message: fmt.Sprintf("PostgreSQL setting %s is shadowed by %s (expected %s)", name, entry.SourceFile, expectedPath),
			}
		}

		if expVal, hasExp := expectedValues[name]; hasExp {
			parsedVal := strings.Trim(strings.TrimSpace(entry.Setting), "'\"")
			if parsedVal != expVal {
				return &ApplyError{
					Code:    "postgres_setting_value_mismatch",
					Message: fmt.Sprintf("setting %s has parsed value %q in pg_file_settings, expected %q", name, parsedVal, expVal),
				}
			}
		}
	}

	return nil
}
