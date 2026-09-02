package executor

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

		opErr := e.executeOperation(ctx, op, envGetter)
		if opErr != nil {
			report.Status = ApplyStatusPartial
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

	// 5. Post-apply discovery and convergence verification
	postFacts, postErr := e.Discoverer.Discover(ctx)
	if postErr == nil {
		recReport := e.Evaluator.Evaluate(postFacts)
		report.RecoveryStatus = recReport.Status

		// Verify effective sourcefile ownership for all managed parameters
		var hasPgConfOp bool
		var pgConfPath string
		for _, op := range doc.Operations {
			if op.Kind == domain.OpPostgresConfigWrite && op.PostgresConfig != nil {
				hasPgConfOp = true
				pgConfPath = op.PostgresConfig.Path
				break
			}
		}

		if hasPgConfOp {
			for name, src := range postFacts.Postgres.SettingSources {
				if src.SourceFile != pgConfPath {
					report.Status = ApplyStatusBlocked
					report.Error = &ApplyError{
						Code:    "postgres_setting_shadowed",
						Message: fmt.Sprintf("effective setting %s is controlled by %s, not %s", name, src.SourceFile, pgConfPath),
					}
					return report, report.Error
				}
			}
		}
	}

	if report.Error == nil {
		report.Status = ApplyStatusConverged
		report.ConfigurationStatus = "converged"
		return report, nil
	}

	return report, report.Error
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

func (e *Executor) executeOperation(ctx context.Context, op domain.Operation, envGetter func(string) string) *ApplyError {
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
		if err := AtomicWriteFile(op.PostgresConfig.Path, op.PostgresConfig.Content, 0640, op.PostgresConfig.Owner, op.PostgresConfig.Group); err != nil {
			return &ApplyError{
				Code:    "postgres_config_write_failed",
				Message: fmt.Sprintf("failed writing postgres config %s", op.PostgresConfig.Path),
				Detail:  err.Error(),
			}
		}

		if checkErr := e.verifyFileSettingsPreRestart(ctx, op.PostgresConfig.Path); checkErr != nil {
			_ = os.Remove(op.PostgresConfig.Path)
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

func (e *Executor) verifyFileSettingsPreRestart(ctx context.Context, expectedPath string) *ApplyError {
	connector := e.Connector
	if connector == nil {
		connector = postgres.DefaultConnector
	}

	connCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	conn, err := connector(connCtx, "host=/var/run/postgresql user=postgres dbname=postgres sslmode=disable")
	if err != nil {
		// If PostgreSQL isn't running or socket is elsewhere, rely on post-restart verification
		return nil
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	rows, err := conn.Query(ctx, postgres.QueryFileSettings)
	if err != nil {
		return nil
	}
	defer rows.Close()

	type fileSetting struct {
		name       string
		sourcefile string
		errStr     string
		seqno      int
	}

	latestPerParam := make(map[string]fileSetting)
	for rows.Next() {
		var fs fileSetting
		if scanErr := rows.Scan(&fs.name, &fs.sourcefile, &fs.errStr, &fs.seqno); scanErr == nil {
			latestPerParam[fs.name] = fs
		}
	}

	for _, name := range []string{"wal_level", "archive_mode", "archive_command"} {
		if fs, ok := latestPerParam[name]; ok {
			if fs.errStr != "" {
				return &ApplyError{
					Code:    "postgres_setting_error",
					Message: fmt.Sprintf("syntax error in PostgreSQL config %s for %s: %s", fs.sourcefile, fs.name, fs.errStr),
				}
			}
			if fs.sourcefile != expectedPath {
				return &ApplyError{
					Code:    "postgres_setting_shadowed",
					Message: fmt.Sprintf("PostgreSQL setting %s is shadowed by %s (expected %s)", fs.name, fs.sourcefile, expectedPath),
				}
			}
		}
	}

	return nil
}
