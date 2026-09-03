package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/minibikini/pgsafe/internal/pgbackrest"
	"github.com/minibikini/pgsafe/internal/planner"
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
	LookupUID  func(string) (int, error)
	LookupGID  func(string) (int, error)
	RemoveFile func(string) error
}

func NewExecutor(runner exec.CommandRunner) *Executor {
	return &Executor{
		Runner:     runner,
		Discoverer: discovery.NewDiscoverer(runner),
		Evaluator:  health.DefaultEvaluator{},
		Connector:  postgres.DefaultConnector,
		EnvGetter:  os.Getenv,
		LookupUID:  DefaultLookupUID,
		LookupGID:  DefaultLookupGID,
		RemoveFile: os.Remove,
	}
}

func (e *Executor) removeFile(path string) error {
	if e != nil && e.RemoveFile != nil {
		return e.RemoveFile(path)
	}
	return os.Remove(path)
}

var SystemdUnitsDir = "/etc/systemd/system"

var SystemdSearchDirs = []string{
	"/etc/systemd/system",
	"/run/systemd/system",
	"/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

func getEffectiveSystemdSearchDirs() []string {
	seen := make(map[string]bool)
	var dirs []string
	if SystemdUnitsDir != "" {
		dirs = append(dirs, SystemdUnitsDir)
		seen[SystemdUnitsDir] = true
	}
	for _, d := range SystemdSearchDirs {
		if d != "" && !seen[d] {
			dirs = append(dirs, d)
			seen[d] = true
		}
	}
	return dirs
}


func (e *Executor) Execute(ctx context.Context, doc domain.PlanDocument, opts ExecuteOptions) (ApplyReport, error) {
	planID := CalculatePlanID(doc)
	report := NewApplyReport(planID, doc.TargetCluster)

	if e == nil || e.Runner == nil || e.Discoverer == nil {
		report.Status = ApplyStatusBlocked
		report.ConfigurationStatus = "unverified"
		report.Error = &ApplyError{
			Code:    "executor_not_initialized",
			Message: "executor requires non-nil Runner and Discoverer to guarantee semantic safety",
		}
		return report, report.Error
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
		if facts.Postgres.MajorVersion != doc.TargetCluster.MajorVersion || facts.Postgres.ClusterName != doc.TargetCluster.ClusterName || facts.Postgres.ServiceUnit != doc.TargetCluster.ServiceUnit {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "target_cluster_mismatch",
				Message: fmt.Sprintf("target cluster identity changed: %s (%s)", facts.Postgres.ClusterName, facts.Postgres.ServiceUnit),
			}
			return report, report.Error
		}
		if facts.Postgres.DataDirectory != doc.TargetCluster.DataDirectory {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "target_cluster_mismatch",
				Message: fmt.Sprintf("target cluster data_directory changed: expected %s, found %s", doc.TargetCluster.DataDirectory, facts.Postgres.DataDirectory),
			}
			return report, report.Error
		}
		if facts.Postgres.SocketDirectory != doc.TargetCluster.SocketDirectory {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "target_cluster_mismatch",
				Message: fmt.Sprintf("target cluster socket_directory changed: expected %s, found %s", doc.TargetCluster.SocketDirectory, facts.Postgres.SocketDirectory),
			}
			return report, report.Error
		}
		if facts.Postgres.Port != doc.TargetCluster.Port {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "target_cluster_mismatch",
				Message: fmt.Sprintf("target cluster port changed: expected %d, found %d", doc.TargetCluster.Port, facts.Postgres.Port),
			}
			return report, report.Error
		}
		if facts.Postgres.ClusterUser != doc.TargetCluster.ClusterUser {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "target_cluster_mismatch",
				Message: fmt.Sprintf("target cluster user changed: expected %s, found %s", doc.TargetCluster.ClusterUser, facts.Postgres.ClusterUser),
			}
			return report, report.Error
		}

	envGetter := e.EnvGetter
	if envGetter == nil {
		envGetter = os.Getenv
	}

	// 3. Global Preflight across external baseline
	for _, op := range doc.Operations {
		switch op.Kind {
		case domain.OpFileWrite, domain.OpPostgresConfigWrite, domain.OpSecretMaterialize, domain.OpSecretRemove, domain.OpSystemdUnitWrite, domain.OpPgBackRestDefaultConfigRemove:
			res := e.evaluatePrecondition(ctx, op, doc, envGetter)
			if res.State == PreconditionConflict {
				report.Status = ApplyStatusBlocked
				report.Error = &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("preflight check failed on operation %s: %s", op.ID, res.Reason),
				}
				return report, report.Error
			}
		}
	}

	// Global preflight for mutation operations with external prerequisites (OpStanzaCreate and OpSystemdUnitEnableStart)
	if baselineErr := e.verifyMutationExternalBaseline(ctx, doc); baselineErr != nil {
		report.Status = ApplyStatusBlocked
		report.Error = baselineErr
		return report, report.Error
	}

	// Global preflight for S3 shared secrets: env variables must exist, have no control chars, and match postcondition fingerprints
	if doc.RepositoryPostcondition != nil &&
		doc.RepositoryPostcondition.Type == domain.RepoTypeS3 &&
		doc.RepositoryPostcondition.S3 != nil &&
		doc.RepositoryPostcondition.S3.Auth == domain.S3AuthShared {
		envKey := envGetter("AWS_ACCESS_KEY_ID")
		envSec := envGetter("AWS_SECRET_ACCESS_KEY")
		if envKey == "" || envSec == "" {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "secret_source_unavailable",
				Message: "preflight check failed: AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY is empty in environment",
			}
			return report, report.Error
		}
		if strings.ContainsAny(envKey, "\r\n\x00") || strings.ContainsAny(envSec, "\r\n\x00") {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: "preflight check failed: secret environment variables contain forbidden control characters",
			}
			return report, report.Error
		}
		if HashString(envKey) != doc.RepositoryPostcondition.S3.KeyFingerprint ||
			HashString(envSec) != doc.RepositoryPostcondition.S3.SecretFingerprint {
			report.Status = ApplyStatusBlocked
			report.Error = &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: "preflight check failed: secret environment variables have been rotated since plan creation",
			}
			return report, report.Error
		}
	}

	// If dry-run requested, report planned vs converged without executing mutations
	if opts.DryRun {
		if len(doc.Operations) > 0 {
			report.Status = ApplyStatusDryRun
			report.ConfigurationStatus = "unapplied"
			return report, nil
		}
		// Empty operations: must prove desired state is already 100% converged!
		if postErr := e.verifyPostconditions(ctx, doc); postErr != nil {
			report.Status = ApplyStatusPartial
			report.ConfigurationStatus = "diverged"
			report.Error = postErr
			return report, report.Error
		}
		report.Status = ApplyStatusConverged
		report.ConfigurationStatus = "converged"
		return report, nil
	}

	// Verify unmanaged resources baseline (resources without mutation operation must already equal semantic After)
	if e.Discoverer != nil {
		if unmanagedErr := e.verifyUnmanagedBaseline(ctx, doc); unmanagedErr != nil {
			if len(doc.Operations) == 0 {
				report.Status = ApplyStatusPartial
				report.ConfigurationStatus = "diverged"
			} else {
				report.Status = ApplyStatusBlocked
				report.ConfigurationStatus = "unapplied"
			}
			report.Error = unmanagedErr
			return report, report.Error
		}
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

	for _, op := range orderedOps {
		// Re-evaluate CAS immediately before mutation
		res := e.evaluatePrecondition(ctx, op, doc, envGetter)
		if res.State == PreconditionConflict {
			report.Status = ApplyStatusPartial
			resOp := opResults[op.ID]
			resOp.Status = OpStatusFailed
			resOp.Error = &ApplyError{
				Code:    "stale_plan_mutation_conflict",
				Message: fmt.Sprintf("immediate CAS conflict on %s: %s", op.ID, res.Reason),
			}
			opResults[op.ID] = resOp
			report.Error = resOp.Error
			break
		}

		if res.State == PreconditionAlreadySatisfied {
			resOp := opResults[op.ID]
			resOp.Status = OpStatusAlreadySatisfied
			opResults[op.ID] = resOp
			continue
		}

		// Mutation begins
		report.MutationStarted = true

		opErr := e.executeOperation(ctx, op, doc, envGetter)
		if opErr != nil {
			report.Status = ApplyStatusPartial
			report.ConfigurationStatus = "diverged"
			resOp := opResults[op.ID]
			resOp.Status = OpStatusFailed
			resOp.Error = opErr
			opResults[op.ID] = resOp
			report.Error = opErr
			break
		}

		// Generic verify-After: every mutation (except pure trigger barriers like daemon-reload)
		// must immediately evaluate to PreconditionAlreadySatisfied.
		if op.Kind != domain.OpSystemdDaemonReload {
			afterRes := e.evaluatePrecondition(ctx, op, doc, envGetter)
			if afterRes.State != PreconditionAlreadySatisfied {
				report.Status = ApplyStatusPartial
				report.ConfigurationStatus = "diverged"
				resOp := opResults[op.ID]
				resOp.Status = OpStatusFailed
				resOp.Error = &ApplyError{
					Code:    "operation_after_verification_failed",
					Message: fmt.Sprintf("operation %s applied but verify-after failed: %s (state: %s)", op.ID, afterRes.Reason, afterRes.State),
				}
				opResults[op.ID] = resOp
				report.Error = resOp.Error
				break
			}
		}

		resOp := opResults[op.ID]
		resOp.Status = OpStatusApplied
		opResults[op.ID] = resOp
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

	// 5. Post-apply discovery and convergence verification (mandatory)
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
	expectedPgConfPath := doc.PostgresPostcondition.ConfigPath
	expectedValues := make(map[string]string)
	for _, s := range doc.PostgresPostcondition.Settings {
		expectedValues[s.Name] = s.Value
	}

	for _, name := range []string{"wal_level", "archive_mode", "archive_command"} {
		srcFact, hasSrc := postFacts.Postgres.SettingSources[name]
		if !hasSrc || srcFact.SourceFile != expectedPgConfPath {
			actualSrc := "none"
			if hasSrc {
				actualSrc = srcFact.SourceFile
			}
			report.Status = ApplyStatusPartial
			report.ConfigurationStatus = "diverged"
			report.Error = &ApplyError{
				Code:    "postgres_setting_shadowed",
				Message: fmt.Sprintf("post-apply verification failed: setting %s is defined in %s, not in %s", name, actualSrc, expectedPgConfPath),
			}
			return report, report.Error
		}

		expVal := expectedValues[name]
		actualVal := srcFact.Value
		if actualVal != expVal {
			report.Status = ApplyStatusPartial
			report.ConfigurationStatus = "diverged"
			report.Error = &ApplyError{
				Code:    "postgres_setting_value_mismatch",
				Message: fmt.Sprintf("effective setting %s is %q, expected %q", name, actualVal, expVal),
			}
			return report, report.Error
		}
	}
	// Verify Repository and Schedule Postconditions across filesystem & systemd
	if postErr := e.verifyPostconditions(ctx, doc); postErr != nil {
		report.Status = ApplyStatusPartial
		report.ConfigurationStatus = "diverged"
		report.Error = postErr
		return report, report.Error
	}

	report.Status = ApplyStatusConverged
	report.ConfigurationStatus = "converged"
	return report, nil
}

func (e *Executor) executeOperation(ctx context.Context, op domain.Operation, doc domain.PlanDocument, envGetter func(string) string) *ApplyError {
	switch op.Kind {
	case domain.OpPackageInstall:
		res, err := e.Runner.Run(ctx, "apt-get", "install", "-y", "--no-install-recommends", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", op.Package.Name)
		if err != nil || res.ExitCode != 0 {
			return &ApplyError{
				Code:    "package_install_failed",
				Message: fmt.Sprintf("apt-get install %s failed (code %d)", op.Package.Name, res.ExitCode),
				Detail:  string(res.Stderr),
			}
		}

	case domain.OpPgBackRestDefaultConfigRemove:
		if op.DefaultConfigRemove == nil || op.DefaultConfigRemove.Path == "" {
			return &ApplyError{
				Code:    "default_config_remove_failed",
				Message: "missing default config remove payload",
			}
		}
		if err := e.removeFile(op.DefaultConfigRemove.Path); err != nil && !os.IsNotExist(err) {
			return &ApplyError{
				Code:    "file_remove_failed",
				Message: fmt.Sprintf("failed removing %s: %v", op.DefaultConfigRemove.Path, err),
			}
		}

	case domain.OpFileWrite:
		// Canonical bytes generated inside executor from postcondition
		canonicalContent := planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)
		if err := AtomicWriteFile(op.File.Path, canonicalContent, 0640, op.File.Owner, op.File.Group); err != nil {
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

		// Security: Executor generates canonical bytes, not arbitrary untrusted JSON content
		canonicalContent := planner.GeneratePostgresConf(doc.PostgresPostcondition.Stanza)

		if err := AtomicWriteFile(targetPath, canonicalContent, 0640, op.PostgresConfig.Owner, op.PostgresConfig.Group); err != nil {
			return &ApplyError{
				Code:    "postgres_config_write_failed",
				Message: fmt.Sprintf("failed writing postgres config %s", targetPath),
				Detail:  err.Error(),
			}
		}

		if checkErr := e.verifyFileSettingsPreRestart(ctx, doc.TargetCluster, doc.PostgresPostcondition); checkErr != nil {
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
			if strings.ContainsAny(val, "\r\n\x00") {
				return &ApplyError{
					Code:    "secret_value_invalid",
					Message: fmt.Sprintf("environment variable %s contains forbidden control characters", b.SourceEnv),
				}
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
		if doc.PostgresPostcondition != nil {
			if checkErr := e.verifyFileSettingsPreRestart(ctx, doc.TargetCluster, doc.PostgresPostcondition); checkErr != nil {
				return checkErr
			}
		}
		res, err := e.Runner.Run(ctx, "systemctl", "restart", op.Service.ServiceName)
		if err != nil || res.ExitCode != 0 {
			jRes, _ := e.Runner.Run(ctx, "journalctl", "-u", op.Service.ServiceName, "-n", "30", "--no-pager")
			return &ApplyError{
				Code:    "service_restart_failed",
				Message: fmt.Sprintf("systemctl restart %s failed (code %d)", op.Service.ServiceName, res.ExitCode),
				Detail:  string(jRes.Stdout),
			}
		}

	case domain.OpServiceReload:
		if doc.PostgresPostcondition != nil {
			if checkErr := e.verifyFileSettingsPreRestart(ctx, doc.TargetCluster, doc.PostgresPostcondition); checkErr != nil {
				return checkErr
			}
		}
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
		if doc.RepositoryPostcondition != nil && doc.RepositoryPostcondition.Type == domain.RepoTypePosix && doc.RepositoryPostcondition.PosixPath != "" {
			repoDir := doc.RepositoryPostcondition.PosixPath
			// Only create and configure directory if it does NOT already exist.
			// Pre-existing directories must NEVER have their ownership or mode mutated.
			if _, statErr := os.Stat(repoDir); os.IsNotExist(statErr) {
				if os.Geteuid() == 0 || !strings.HasPrefix(repoDir, "/var/lib/") {
					clusterUser := doc.TargetCluster.ClusterUser
					if clusterUser == "" {
						clusterUser = "postgres"
					}
					if err := os.MkdirAll(repoDir, 0750); err != nil {
						return &ApplyError{
							Code:    "stanza_create_failed",
							Message: fmt.Sprintf("failed to create posix repository directory %s", repoDir),
							Detail:  err.Error(),
						}
					}
					lookupUID := e.LookupUID
					if lookupUID == nil {
						lookupUID = DefaultLookupUID
					}
					lookupGID := e.LookupGID
					if lookupGID == nil {
						lookupGID = DefaultLookupGID
					}
					uid, _ := lookupUID(clusterUser)
					gid, _ := lookupGID(clusterUser)
					if uid != -1 && gid != -1 {
						_ = ChownFunc(repoDir, uid, gid)
					}
					_ = os.Chmod(repoDir, 0750)
				}
			}
		}
		res, err := e.Runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+op.Stanza.Stanza, "stanza-create")
		if err != nil || res.ExitCode != 0 {
			return &ApplyError{
				Code:    "stanza_create_failed",
				Message: fmt.Sprintf("pgbackrest stanza-create for %s failed", op.Stanza.Stanza),
				Detail:  string(res.Stderr),
			}
		}

	case domain.OpSystemdUnitWrite:
		targetPath := filepath.Join(SystemdUnitsDir, op.Systemd.UnitName)
		var canonicalUnit string
		switch op.Systemd.UnitName {
		case "pgsafe-backup-full.service":
			canonicalUnit = planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "full")
		case "pgsafe-backup-diff.service":
			canonicalUnit = planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "diff")
		case "pgsafe-backup-full.timer":
			canonicalUnit = planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "full", doc.SchedulePostcondition.FullOnCalendar)
		case "pgsafe-backup-diff.timer":
			canonicalUnit = planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "diff", doc.SchedulePostcondition.DiffOnCalendar)
		default:
			canonicalUnit = op.Systemd.Content
		}
		if err := AtomicWriteFile(targetPath, canonicalUnit, 0644, "root", "root"); err != nil {
			return &ApplyError{
				Code:    "systemd_unit_write_failed",
				Message: fmt.Sprintf("failed writing systemd unit %s", targetPath),
				Detail:  err.Error(),
			}
		}

	case domain.OpSystemdDaemonReload:
		res, err := e.Runner.Run(ctx, "systemctl", "daemon-reload")
		if err != nil || res.ExitCode != 0 {
			return &ApplyError{
				Code:    "systemd_daemon_reload_failed",
				Message: fmt.Sprintf("systemctl daemon-reload failed (code %d)", res.ExitCode),
				Detail:  string(res.Stderr),
			}
		}

	case domain.OpSystemdUnitEnableStart:
		res, err := e.Runner.Run(ctx, "systemctl", "enable", "--now", op.Systemd.UnitName)
		if err != nil || res.ExitCode != 0 {
			return &ApplyError{
				Code:    "systemd_unit_enable_failed",
				Message: fmt.Sprintf("systemctl enable --now %s failed (code %d)", op.Systemd.UnitName, res.ExitCode),
				Detail:  string(res.Stderr),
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
	priority := func(k domain.OperationKind) int {
		switch k {
		case domain.OpPackageInstall:
			return 10
		case domain.OpPgBackRestDefaultConfigRemove:
			return 15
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
		case domain.OpSystemdDaemonReload:
			return 70
		case domain.OpSystemdUnitEnableStart:
			return 80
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
		connStr := fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable", target.SocketDirectory, target.Port)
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

	// If running as root on Linux with runner available, run privilege-separated helper strictly as user postgres
	if os.Geteuid() == 0 && e.Runner != nil && target.SocketDirectory != "" && target.Port > 0 {
		selfExe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("failed getting executable path: %w", err)
		}
		res, err := e.Runner.Run(ctx, "runuser", "-u", "postgres", "--", selfExe, "__validate-file-settings", "--socket", target.SocketDirectory, "--port", strconv.Itoa(target.Port))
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

func (e *Executor) verifyFileSettingsPreRestart(ctx context.Context, target domain.ClusterIdentifier, postcond *domain.PostgresPostcondition) *ApplyError {
	if postcond == nil {
		return nil
	}
	expectedPath := postcond.ConfigPath
	if len(postcond.Settings) != 3 {
		return &ApplyError{
			Code:    "postgres_config_validation_failed",
			Message: fmt.Sprintf("managed config must define exactly 3 settings, got %d", len(postcond.Settings)),
		}
	}

	entries, err := e.fetchFileSettings(ctx, target)
	if err != nil {
		return &ApplyError{
			Code:    "postgres_config_validation_failed",
			Message: fmt.Sprintf("failed querying pg_file_settings before restart: %v", err),
		}
	}

	expectedValues := make(map[string]string)
	for _, s := range postcond.Settings {
		expectedValues[s.Name] = strings.Trim(strings.TrimSpace(s.Value), "'\"")
	}

	// 1. Check for ANY syntax/configuration error across all configuration files.
	// In PostgreSQL pg_file_settings, postmaster-context settings report
	// error="setting could not be applied" when read by a running server before restart.
	// We strictly permit this error ONLY for pgsafe-managed restart-required settings
	// located in expectedPath whose parsed value already matches the postcondition.
	for _, entry := range entries {
		if entry.Error != "" {
			isManagedRestartSetting := entry.Error == "setting could not be applied" &&
				entry.SourceFile == expectedPath &&
				(entry.Name == "archive_mode" || entry.Name == "wal_level") &&
				strings.Trim(strings.TrimSpace(entry.Setting), "'\"") == expectedValues[entry.Name]

			if !isManagedRestartSetting {
				return &ApplyError{
					Code:    "postgres_setting_error",
					Message: fmt.Sprintf("syntax error in PostgreSQL configuration file %s (seqno %d): %s", entry.SourceFile, entry.SeqNo, entry.Error),
				}
			}
		}
	}

	// 2. Track latest entry per managed setting by max seqno
	latestPerParam := make(map[string]postgres.FileSettingEntry)
	for _, entry := range entries {
		if entry.Name == "wal_level" || entry.Name == "archive_mode" || entry.Name == "archive_command" {
			prev, ok := latestPerParam[entry.Name]
			if !ok || entry.SeqNo > prev.SeqNo {
				latestPerParam[entry.Name] = entry
			}
		}
	}

	// 3. Ensure ALL 3 managed settings are present, owned by expectedPath, and have exact desired parsed values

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

		expVal, hasExp := expectedValues[name]
		if !hasExp {
			return &ApplyError{
				Code:    "postgres_config_validation_failed",
				Message: fmt.Sprintf("missing expected value definition for setting %s", name),
			}
		}

		parsedVal := strings.Trim(strings.TrimSpace(entry.Setting), "'\"")
		if parsedVal != expVal {
			return &ApplyError{
				Code:    "postgres_setting_value_mismatch",
				Message: fmt.Sprintf("setting %s has parsed value %q in pg_file_settings, expected %q", name, parsedVal, expVal),
			}
		}
	}

	return nil
}

func verifyCanonicalSecretsFile(content []byte, expKeyFP, expSecFP string) *ApplyError {
	text := string(content)
	lines := strings.Split(text, "\n")
	if len(lines) != 4 || lines[3] != "" {
		return &ApplyError{
			Code:    "secrets_format_invalid",
			Message: fmt.Sprintf("secrets file must contain exactly 3 lines followed by newline (got %d lines)", len(lines)),
		}
	}
	if lines[0] != "[global]" {
		return &ApplyError{
			Code:    "secrets_format_invalid",
			Message: fmt.Sprintf("secrets file first line must be '[global]', got %q", lines[0]),
		}
	}

	var key, secret string
	var hasKey, hasSec bool

	for _, l := range lines[1:3] {
		if strings.HasPrefix(l, "repo1-s3-key=") {
			if hasKey {
				return &ApplyError{Code: "secrets_format_invalid", Message: "duplicate repo1-s3-key in secrets file"}
			}
			hasKey = true
			key = strings.TrimPrefix(l, "repo1-s3-key=")
		} else if strings.HasPrefix(l, "repo1-s3-key-secret=") {
			if hasSec {
				return &ApplyError{Code: "secrets_format_invalid", Message: "duplicate repo1-s3-key-secret in secrets file"}
			}
			hasSec = true
			secret = strings.TrimPrefix(l, "repo1-s3-key-secret=")
		} else {
			return &ApplyError{
				Code:    "secrets_format_invalid",
				Message: fmt.Sprintf("unexpected directive %q in secrets file", l),
			}
		}
	}

	if !hasKey || !hasSec {
		return &ApplyError{
			Code:    "secrets_format_invalid",
			Message: "secrets file missing required keys",
		}
	}

	if strings.ContainsAny(key, "\r\n\x00") || strings.ContainsAny(secret, "\r\n\x00") {
		return &ApplyError{
			Code:    "secrets_format_invalid",
			Message: "secrets file values contain forbidden control characters",
		}
	}

	canonical := fmt.Sprintf("[global]\nrepo1-s3-key=%s\nrepo1-s3-key-secret=%s\n", key, secret)
	if !bytes.Equal(content, []byte(canonical)) {
		return &ApplyError{
			Code:    "secrets_format_invalid",
			Message: "secrets file content does not match canonical representation byte-for-byte",
		}
	}

	if expKeyFP != "" && HashString(key) != expKeyFP {
		return &ApplyError{
			Code:    "repository_postcondition_unmet",
			Message: "secrets file repo1-s3-key fingerprint does not match repository postcondition",
		}
	}
	if expSecFP != "" && HashString(secret) != expSecFP {
		return &ApplyError{
			Code:    "repository_postcondition_unmet",
			Message: "secrets file repo1-s3-key-secret fingerprint does not match repository postcondition",
		}
	}

	return nil
}

func (e *Executor) verifyMutationExternalBaseline(ctx context.Context, doc domain.PlanDocument) *ApplyError {
	if e.Runner == nil {
		return nil
	}

	unitWritePlanned := make(map[string]bool)
	hasPackageInstall := false
	var stanzaOp *domain.Operation

	for i := range doc.Operations {
		op := &doc.Operations[i]
		if op.Kind == domain.OpSystemdUnitWrite && op.Systemd != nil {
			unitWritePlanned[op.Systemd.UnitName] = true
		}
		if op.Kind == domain.OpPackageInstall && op.Package != nil && op.Package.Name == "pgbackrest" {
			hasPackageInstall = true
		}
		if op.Kind == domain.OpStanzaCreate {
			stanzaOp = op
		}
	}

	// 1. Check external baseline for OpStanzaCreate if present in plan
	if stanzaOp != nil && stanzaOp.Stanza != nil {
		targetStanza := stanzaOp.Stanza.Stanza
		expectedSysID := stanzaOp.Stanza.TargetSystemIdentifier

		binPath, lookErr := e.Runner.LookPath("pgbackrest")
		if lookErr != nil {
			// Exact executable-not-found + package.install planned -> legitimate defer
			if (errors.Is(lookErr, exec.ErrNotFound) || errors.Is(lookErr, os.ErrNotExist)) && hasPackageInstall {
				// Inspection legitimately deferred to per-operation CAS
			} else {
				// Arbitrary inspection error, permission denied, PATH error, or not-found WITHOUT package.install
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("failed to resolve pgbackrest executable path: %v", lookErr),
				}
			}
		} else if binPath == "" {
			// Empty path + nil error -> invalid inspector result
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: "LookPath returned empty path for pgbackrest without error",
			}
		} else {
			// Binary is inspectable right now
			res, err := e.Runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+targetStanza, "info", "--output=json")
			if err != nil || res.ExitCode != 0 {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("failed running pgbackrest info on preflight: %v (exit %d: %s)", err, res.ExitCode, string(res.Stderr)),
				}
			}

			var stanzas []pgbackrest.StanzaInfo
			if err := json.Unmarshal(res.Stdout, &stanzas); err != nil {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("malformed pgbackrest info JSON on preflight: %v", err),
				}
			}

			foundStanza := false
			for _, s := range stanzas {
				if s.Name != targetStanza {
					continue
				}
				foundStanza = true
				if s.Status.Code == 1 {
					// Documented missing stanza path -> baseline OK
					break
				}
				if s.Status.Code == 0 || s.Status.Code == 2 {
					if len(s.DB) == 0 {
						return &ApplyError{
							Code:    "stale_plan_precondition_failed",
							Message: fmt.Sprintf("stanza %s exists with status code 0 but no database records", targetStanza),
						}
					}
					var latestDB *pgbackrest.DBInfo
					for i := range s.DB {
						db := &s.DB[i]
						if latestDB == nil || db.ID > latestDB.ID {
							latestDB = db
						}
					}
					if latestDB != nil && latestDB.SystemID.String() == expectedSysID {
						// Exact desired stanza + sysid -> baseline OK
						break
					}
					actualID := "unknown"
					if latestDB != nil {
						actualID = latestDB.SystemID.String()
					}
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("stanza %s exists with different system_identifier: expected %s, found %s", targetStanza, expectedSysID, actualID),
					}
				}
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("stanza %s in unexpected status code %d: %s", targetStanza, s.Status.Code, s.Status.Message),
				}
			}
			if !foundStanza {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("target stanza %s absence not proven via documented status.code=1 in pgbackrest info", targetStanza),
				}
			}
		}
	}

	// 2. Check external runtime baseline for OpSystemdUnitEnableStart if present in plan
	for i := range doc.Operations {
		op := &doc.Operations[i]
		if op.Kind != domain.OpSystemdUnitEnableStart || op.Systemd == nil {
			continue
		}

		unitName := op.Systemd.UnitName
		var timerName, serviceName string
		switch unitName {
		case "pgsafe-backup-full.timer":
			timerName = "pgsafe-backup-full.timer"
			serviceName = "pgsafe-backup-full.service"
		case "pgsafe-backup-diff.timer":
			timerName = "pgsafe-backup-diff.timer"
			serviceName = "pgsafe-backup-diff.service"
		default:
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unsupported unit for enable_start: %s", unitName),
			}
		}

		// Check timer runtime state using common classifier
		timerState, timerReason := e.classifyTimerRuntimeState(ctx, timerName)
		if timerState == PreconditionConflict {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: timerReason,
			}
		}
		if timerReason == "not-found" {
			if !unitWritePlanned[timerName] {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("timer %s is not-found and plan contains no unit_write operation for it", timerName),
				}
			}
		}

		// Check service runtime state (oneshot service: check not masked, and if not-found check unitWritePlanned)
		resSvcEn, errSvcEn := e.Runner.Run(ctx, "systemctl", "is-enabled", serviceName)
		svcEnOut := strings.TrimSpace(string(resSvcEn.Stdout))
		if strings.Contains(svcEnOut, "masked") {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("systemd service %s is masked (%s); manual unmask required", serviceName, svcEnOut),
			}
		}
		if svcEnOut == "not-found" || resSvcEn.ExitCode == 4 {
			if !unitWritePlanned[serviceName] {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("service %s is not-found and plan contains no unit_write operation for it", serviceName),
				}
			}
		} else if errSvcEn != nil && resSvcEn.ExitCode != 1 && resSvcEn.ExitCode != 0 {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("systemctl is-enabled failed for service %s (exit %d): %v", serviceName, resSvcEn.ExitCode, errSvcEn),
			}
		}

		// Strict inspection of DropInPaths and provenance across both timer and service
		for _, uName := range []string{timerName, serviceName} {
			// 1. Check drop-in overrides across all systemd search locations
			for _, searchDir := range getEffectiveSystemdSearchDirs() {
				dropInDir := filepath.Join(searchDir, uName+".d")
				entries, dirErr := os.ReadDir(dropInDir)
				if dirErr == nil {
					if len(entries) > 0 {
						return &ApplyError{
							Code:    "stale_plan_precondition_failed",
							Message: fmt.Sprintf("unit %s has active drop-in overrides directory on disk (%s); manual resolution required", uName, dropInDir),
						}
					}
				} else if !errors.Is(dirErr, os.ErrNotExist) {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("failed inspecting drop-in directory %s: %v", dropInDir, dirErr),
					}
				}

				// Check foreign unit file in other systemd directories
				if searchDir != SystemdUnitsDir {
					foreignUnit := filepath.Join(searchDir, uName)
					fSnap, fErr := SnapshotFile(foreignUnit)
					if fErr != nil {
						return &ApplyError{
							Code:    "stale_plan_precondition_failed",
							Message: fmt.Sprintf("failed inspecting potential foreign unit file %s: %v", foreignUnit, fErr),
						}
					}
					if fSnap.Exists {
						return &ApplyError{
							Code:    "stale_plan_precondition_failed",
							Message: fmt.Sprintf("foreign unit file %s already exists in %s; manual resolution required", uName, searchDir),
						}
					}
				}
			}

			// 2. Snapshot target unit file in SystemdUnitsDir
			unitPath := filepath.Join(SystemdUnitsDir, uName)
			unitSnap, snapErr := SnapshotFile(unitPath)
			if snapErr != nil {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("failed inspecting unit file %s: %v", unitPath, snapErr),
				}
			}

			if !unitSnap.Exists {
				if !unitWritePlanned[uName] {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unit %s does not exist on disk and plan has no unit_write for it", uName),
					}
				}
			}

			// 3. Strict systemctl show inspection: must succeed, have DropInPaths, and have no overrides
			showRes, showErr := e.Runner.Run(ctx, "systemctl", "show", uName, "--property=FragmentPath,DropInPaths")
			if showErr != nil || showRes.ExitCode != 0 {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("systemctl show failed for unit %s (exit %d): %v", uName, showRes.ExitCode, showErr),
				}
			}
			var foundFrag, foundDrop bool
			var fragPath, dropIns string
			for _, l := range strings.Split(string(showRes.Stdout), "\n") {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "FragmentPath=") {
					foundFrag = true
					fragPath = strings.TrimSpace(strings.TrimPrefix(l, "FragmentPath="))
				}
				if strings.HasPrefix(l, "DropInPaths=") {
					foundDrop = true
					dropIns = strings.TrimSpace(strings.TrimPrefix(l, "DropInPaths="))
				}
			}
			if !foundDrop {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("systemctl show for unit %s missing DropInPaths property", uName),
				}
			}
			if dropIns != "" {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("unit %s has active drop-in overrides (%s); manual resolution required", uName, dropIns),
				}
			}
			if !foundFrag {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("systemctl show for unit %s missing FragmentPath property", uName),
				}
			}

			if unitSnap.Exists {
				// Target exists on disk: FragmentPath MUST equal exact target path, regardless of planned write
				if fragPath != unitPath {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unit %s FragmentPath=%q does not match expected %q; manual resolution required", uName, fragPath, unitPath),
					}
				}
			} else {
				// Target absent on disk:
				// If exact unit_write is planned: FragmentPath MUST be empty (not loaded from foreign source like /run or generator)
				if fragPath != "" {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unit %s is absent in %s but loaded from foreign FragmentPath=%q; manual resolution required", uName, SystemdUnitsDir, fragPath),
					}
				}
			}
		}
	}

	return nil
}

func (e *Executor) verifyUnmanagedBaseline(ctx context.Context, doc domain.PlanDocument) *ApplyError {
	hasPgConfWrite := false
	hasPgBackRestConfWrite := false
	hasDefaultConfigRemove := false
	hasSecretOp := false
	hasStanzaCreate := false
	unitsWritten := make(map[string]bool)
	timersEnabledStarted := make(map[string]bool)

	for _, op := range doc.Operations {
		switch op.Kind {
		case domain.OpPostgresConfigWrite:
			hasPgConfWrite = true
		case domain.OpFileWrite:
			if filepath.Clean(op.File.Path) == domain.ManagedConfFilePath {
				hasPgBackRestConfWrite = true
			}
		case domain.OpPgBackRestDefaultConfigRemove:
			hasDefaultConfigRemove = true
		case domain.OpSecretMaterialize, domain.OpSecretRemove:
			hasSecretOp = true
		case domain.OpStanzaCreate:
			hasStanzaCreate = true
		case domain.OpSystemdUnitWrite:
			if op.Systemd != nil {
				unitsWritten[op.Systemd.UnitName] = true
			}
		case domain.OpSystemdUnitEnableStart:
			if op.Systemd != nil {
				timersEnabledStarted[op.Systemd.UnitName] = true
			}
		}
	}

	// 1. Unmanaged Postgres Config
	if !hasPgConfWrite && doc.PostgresPostcondition != nil {
		pgSnap, err := SnapshotFile(doc.PostgresPostcondition.ConfigPath)
		if err != nil || !pgSnap.Exists {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged postgres config file %s is missing or unreadable: %v", doc.PostgresPostcondition.ConfigPath, err),
			}
		}
		if pgSnap.Mode.Perm() != 0640 {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged postgres config file %s has invalid permissions %04o (expected 0640)", doc.PostgresPostcondition.ConfigPath, pgSnap.Mode.Perm()),
			}
		}
		expUID, uidErr := e.lookupExpectedUID("root")
		if uidErr != nil || pgSnap.UID != expUID {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged postgres config file %s has invalid owner UID %d (expected %d/root)", doc.PostgresPostcondition.ConfigPath, pgSnap.UID, expUID),
			}
		}
		expGID, gidErr := e.lookupExpectedGID("postgres")
		if gidErr != nil || pgSnap.GID != expGID {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged postgres config file %s has invalid group GID %d (expected %d/postgres)", doc.PostgresPostcondition.ConfigPath, pgSnap.GID, expGID),
			}
		}
		expConf := planner.GeneratePostgresConf(doc.PostgresPostcondition.Stanza)
		if !bytes.Equal(pgSnap.Content, []byte(expConf)) {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged postgres config file %s does not match canonical postcondition", doc.PostgresPostcondition.ConfigPath),
			}
		}
		if checkErr := e.verifyFileSettingsPreRestart(ctx, doc.TargetCluster, doc.PostgresPostcondition); checkErr != nil {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged postgres file settings invalid: %s", checkErr.Message),
			}
		}
	}

	// 2. Unmanaged pgBackRest Config
	if !hasPgBackRestConfWrite && doc.RepositoryPostcondition != nil {
		snap, err := SnapshotFile(domain.ManagedConfFilePath)
		if err != nil || !snap.Exists {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged pgbackrest config file %s is missing: %v", domain.ManagedConfFilePath, err),
			}
		}
		if snap.Mode.Perm() != 0640 {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged pgbackrest config file %s has invalid permissions %04o (expected 0640)", domain.ManagedConfFilePath, snap.Mode.Perm()),
			}
		}
		expUID, uidErr := e.lookupExpectedUID("root")
		if uidErr != nil || snap.UID != expUID {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged pgbackrest config file %s has invalid owner UID %d (expected %d/root)", domain.ManagedConfFilePath, snap.UID, expUID),
			}
		}
		expGID, gidErr := e.lookupExpectedGID("postgres")
		if gidErr != nil || snap.GID != expGID {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged pgbackrest config file %s has invalid group GID %d (expected %d/postgres)", domain.ManagedConfFilePath, snap.GID, expGID),
			}
		}
		expConf := planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)
		if !bytes.Equal(snap.Content, []byte(expConf)) {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged pgbackrest config file %s does not match repository postcondition", domain.ManagedConfFilePath),
			}
		}
	}

	// 3. Unmanaged Secrets File
	if !hasSecretOp && doc.RepositoryPostcondition != nil {
		secSnap, err := SnapshotFile(domain.ManagedSecretsFilePath)
		if doc.RepositoryPostcondition.Type == domain.RepoTypeS3 && doc.RepositoryPostcondition.S3.Auth == domain.S3AuthShared {
			if err != nil || !secSnap.Exists {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("unmanaged secrets file %s is missing for S3 shared auth: %v", domain.ManagedSecretsFilePath, err),
				}
			}
			if secSnap.Mode.Perm() != 0640 {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("unmanaged secrets file %s has invalid permissions %04o (expected 0640)", domain.ManagedSecretsFilePath, secSnap.Mode.Perm()),
				}
			}
			expUID, uidErr := e.lookupExpectedUID("root")
			if uidErr != nil || secSnap.UID != expUID {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("unmanaged secrets file %s has invalid owner UID %d (expected %d/root)", domain.ManagedSecretsFilePath, secSnap.UID, expUID),
				}
			}
			expGID, gidErr := e.lookupExpectedGID("postgres")
			if gidErr != nil || secSnap.GID != expGID {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("unmanaged secrets file %s has invalid group GID %d (expected %d/postgres)", domain.ManagedSecretsFilePath, secSnap.GID, expGID),
				}
			}
			if secErr := verifyCanonicalSecretsFile(secSnap.Content, doc.RepositoryPostcondition.S3.KeyFingerprint, doc.RepositoryPostcondition.S3.SecretFingerprint); secErr != nil {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("unmanaged secrets file verification failed: %s", secErr.Message),
				}
			}
		} else {
			if secSnap.Exists {
				return &ApplyError{
					Code:    "stale_plan_precondition_failed",
					Message: fmt.Sprintf("unmanaged secrets file %s must not exist for %s repository", domain.ManagedSecretsFilePath, doc.RepositoryPostcondition.Type),
				}
			}
		}
	}

	// 3b. Unmanaged Default pgBackRest Config (/etc/pgbackrest.conf must not exist)
	if !hasDefaultConfigRemove {
		defSnap, err := SnapshotFile(domain.DefaultPgBackRestConfPath)
		if err != nil {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged default pgbackrest config %s inspection failed: %v", domain.DefaultPgBackRestConfPath, err),
			}
		}
		if defSnap.Exists {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged default pgbackrest config %s exists on disk but plan has no cleanup operation", domain.DefaultPgBackRestConfPath),
			}
		}
	}

	// 4. Unmanaged Stanza State
	if !hasStanzaCreate && doc.PostgresPostcondition != nil {
		if stanzaErr := e.verifyStanzaPostcondition(ctx, doc.PostgresPostcondition.Stanza, doc.TargetCluster.SystemIdentifier); stanzaErr != nil {
			return &ApplyError{
				Code:    "stale_plan_precondition_failed",
				Message: fmt.Sprintf("unmanaged pgbackrest stanza verification failed: %s", stanzaErr.Message),
			}
		}
	}

	// 5. Unmanaged Systemd Unit Files & Timers Runtime State
	if doc.SchedulePostcondition != nil {
		stanza := doc.SchedulePostcondition.Stanza
		allUnits := []struct {
			name      string
			canonical string
		}{
			{"pgsafe-backup-full.service", planner.GenerateBackupServiceContent(stanza, "full")},
			{"pgsafe-backup-diff.service", planner.GenerateBackupServiceContent(stanza, "diff")},
			{"pgsafe-backup-full.timer", planner.GenerateBackupTimerContent(stanza, "full", doc.SchedulePostcondition.FullOnCalendar)},
			{"pgsafe-backup-diff.timer", planner.GenerateBackupTimerContent(stanza, "diff", doc.SchedulePostcondition.DiffOnCalendar)},
		}

		for _, u := range allUnits {
			if !unitsWritten[u.name] {
				p := filepath.Join(SystemdUnitsDir, u.name)
				uSnap, err := SnapshotFile(p)
				if err != nil || !uSnap.Exists {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unmanaged unit file %s is missing: %v", p, err),
					}
				}
				if uSnap.Mode.Perm() != 0644 {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unmanaged unit file %s has invalid permissions %04o (expected 0644)", p, uSnap.Mode.Perm()),
					}
				}
				expUID, uidErr := e.lookupExpectedUID("root")
				if uidErr != nil || uSnap.UID != expUID {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unmanaged unit file %s has invalid owner UID %d (expected %d/root)", p, uSnap.UID, expUID),
					}
				}
				expGID, gidErr := e.lookupExpectedGID("root")
				if gidErr != nil || uSnap.GID != expGID {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unmanaged unit file %s has invalid group GID %d (expected %d/root)", p, uSnap.GID, expGID),
					}
				}
				if !bytes.Equal(uSnap.Content, []byte(u.canonical)) {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unmanaged unit file %s does not match canonical schedule postcondition", p),
					}
				}
				if provErr := e.verifySystemdUnitProvenance(ctx, u.name, p); provErr != nil {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unmanaged unit %s provenance failed: %s", u.name, provErr.Message),
					}
				}
			}
		}

		// Check runtime state of unmanaged timers (must already be enabled and active)
		timers := []string{"pgsafe-backup-full.timer", "pgsafe-backup-diff.timer"}
		for _, timerName := range timers {
			if !timersEnabledStarted[timerName] {
				if e.Runner == nil {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("cannot inspect unmanaged timer %s: runner is nil", timerName),
					}
				}
				resEn, errEn := e.Runner.Run(ctx, "systemctl", "is-enabled", timerName)
				resAct, errAct := e.Runner.Run(ctx, "systemctl", "is-active", timerName)
				enOut := strings.TrimSpace(string(resEn.Stdout))
				actOut := strings.TrimSpace(string(resAct.Stdout))
				if errEn != nil || errAct != nil || resEn.ExitCode != 0 || resAct.ExitCode != 0 || enOut != "enabled" || actOut != "active" {
					return &ApplyError{
						Code:    "stale_plan_precondition_failed",
						Message: fmt.Sprintf("unmanaged timer %s must already be enabled and active (is-enabled=%s, is-active=%s)", timerName, enOut, actOut),
					}
				}
			}
		}
	}

	return nil
}

func (e *Executor) verifyPostconditions(ctx context.Context, doc domain.PlanDocument) *ApplyError {
	// 1. PostgreSQL Postcondition
	if doc.PostgresPostcondition != nil {
		pgSnap, err := SnapshotFile(doc.PostgresPostcondition.ConfigPath)
		if err != nil || !pgSnap.Exists {
			return &ApplyError{
				Code:    "postgres_postcondition_unmet",
				Message: fmt.Sprintf("managed postgres config file %s is missing: %v", doc.PostgresPostcondition.ConfigPath, err),
			}
		}
		if pgSnap.Mode.Perm() != 0640 {
			return &ApplyError{
				Code:    "postgres_postcondition_unmet",
				Message: fmt.Sprintf("managed postgres config file %s has invalid permissions %04o (expected 0640)", doc.PostgresPostcondition.ConfigPath, pgSnap.Mode.Perm()),
			}
		}
		expUID, uidErr := e.lookupExpectedUID("root")
		if uidErr != nil || pgSnap.UID != expUID {
			return &ApplyError{
				Code:    "postgres_postcondition_unmet",
				Message: fmt.Sprintf("managed postgres config file %s has invalid owner UID %d (expected %d/root)", doc.PostgresPostcondition.ConfigPath, pgSnap.UID, expUID),
			}
		}
		expGID, gidErr := e.lookupExpectedGID("postgres")
		if gidErr != nil || pgSnap.GID != expGID {
			return &ApplyError{
				Code:    "postgres_postcondition_unmet",
				Message: fmt.Sprintf("managed postgres config file %s has invalid group GID %d (expected %d/postgres)", doc.PostgresPostcondition.ConfigPath, pgSnap.GID, expGID),
			}
		}
		expPgConf := planner.GeneratePostgresConf(doc.PostgresPostcondition.Stanza)
		if !bytes.Equal(pgSnap.Content, []byte(expPgConf)) {
			return &ApplyError{
				Code:    "postgres_postcondition_unmet",
				Message: fmt.Sprintf("managed postgres config file %s does not match canonical postgres postcondition", doc.PostgresPostcondition.ConfigPath),
			}
		}
		// Pre-restart validation barrier: ensure syntax is clean and settings are unshadowed in pg_file_settings
		if checkErr := e.verifyFileSettingsPreRestart(ctx, doc.TargetCluster, doc.PostgresPostcondition); checkErr != nil {
			return checkErr
		}
	}

	// 2. Repository Postcondition & Secrets
	if doc.RepositoryPostcondition != nil {
		snap, err := SnapshotFile(domain.ManagedConfFilePath)
		if err != nil || !snap.Exists {
			return &ApplyError{
				Code:    "repository_postcondition_unmet",
				Message: fmt.Sprintf("managed config file %s is missing", domain.ManagedConfFilePath),
			}
		}
		if snap.Mode.Perm() != 0640 {
			return &ApplyError{
				Code:    "repository_postcondition_unmet",
				Message: fmt.Sprintf("managed config file %s has invalid permissions %04o (expected 0640)", domain.ManagedConfFilePath, snap.Mode.Perm()),
			}
		}
		expUID, uidErr := e.lookupExpectedUID("root")
		if uidErr != nil || snap.UID != expUID {
			return &ApplyError{
				Code:    "repository_postcondition_unmet",
				Message: fmt.Sprintf("managed config file %s has invalid owner UID %d (expected %d/root)", domain.ManagedConfFilePath, snap.UID, expUID),
			}
		}
		expGID, gidErr := e.lookupExpectedGID("postgres")
		if gidErr != nil || snap.GID != expGID {
			return &ApplyError{
				Code:    "repository_postcondition_unmet",
				Message: fmt.Sprintf("managed config file %s has invalid group GID %d (expected %d/postgres)", domain.ManagedConfFilePath, snap.GID, expGID),
			}
		}
		expConf := planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)
		if !bytes.Equal(snap.Content, []byte(expConf)) {
			return &ApplyError{
				Code:    "repository_postcondition_unmet",
				Message: fmt.Sprintf("managed config file %s does not match repository postcondition", domain.ManagedConfFilePath),
			}
		}

		secSnap, err := SnapshotFile(domain.ManagedSecretsFilePath)
		if doc.RepositoryPostcondition.Type == domain.RepoTypeS3 && doc.RepositoryPostcondition.S3.Auth == domain.S3AuthShared {
			if err != nil || !secSnap.Exists {
				return &ApplyError{
					Code:    "repository_postcondition_unmet",
					Message: fmt.Sprintf("managed secrets file %s is missing for S3 shared auth: %v", domain.ManagedSecretsFilePath, err),
				}
			}
			if secSnap.Mode.Perm() != 0640 {
				return &ApplyError{
					Code:    "repository_postcondition_unmet",
					Message: fmt.Sprintf("managed secrets file %s has invalid permissions %04o (expected 0640)", domain.ManagedSecretsFilePath, secSnap.Mode.Perm()),
				}
			}
			expUID, uidErr := e.lookupExpectedUID("root")
			if uidErr != nil || secSnap.UID != expUID {
				return &ApplyError{
					Code:    "repository_postcondition_unmet",
					Message: fmt.Sprintf("managed secrets file %s has invalid owner UID %d (expected %d/root)", domain.ManagedSecretsFilePath, secSnap.UID, expUID),
				}
			}
			expGID, gidErr := e.lookupExpectedGID("postgres")
			if gidErr != nil || secSnap.GID != expGID {
				return &ApplyError{
					Code:    "repository_postcondition_unmet",
					Message: fmt.Sprintf("managed secrets file %s has invalid group GID %d (expected %d/postgres)", domain.ManagedSecretsFilePath, secSnap.GID, expGID),
				}
			}
			if secErr := verifyCanonicalSecretsFile(secSnap.Content, doc.RepositoryPostcondition.S3.KeyFingerprint, doc.RepositoryPostcondition.S3.SecretFingerprint); secErr != nil {
				return secErr
			}
		} else {
			if err == nil && secSnap.Exists {
				return &ApplyError{
					Code:    "repository_postcondition_unmet",
					Message: fmt.Sprintf("managed secrets file %s exists unexpectedly for %s repository", domain.ManagedSecretsFilePath, doc.RepositoryPostcondition.Type),
				}
			}
			if err != nil && !os.IsNotExist(err) {
				return &ApplyError{
					Code:    "repository_postcondition_unmet",
					Message: fmt.Sprintf("failed checking secrets file absence: %v", err),
				}
			}
		}
	}

	// 2b. Default pgBackRest Config Absence Postcondition (/etc/pgbackrest.conf must not exist in desired state)
	defSnap, defErr := SnapshotFile(domain.DefaultPgBackRestConfPath)
	if defErr != nil {
		return &ApplyError{
			Code:    "repository_postcondition_unmet",
			Message: fmt.Sprintf("failed inspecting default pgbackrest config %s: %v", domain.DefaultPgBackRestConfPath, defErr),
		}
	}
	if defSnap.Exists {
		return &ApplyError{
			Code:    "repository_postcondition_unmet",
			Message: fmt.Sprintf("default pgbackrest config %s exists on disk (must not exist in desired state)", domain.DefaultPgBackRestConfPath),
		}
	}

	// 3. Stanza Postcondition Verification (Always proven in desired state)
	if doc.PostgresPostcondition != nil {
		if stanzaErr := e.verifyStanzaPostcondition(ctx, doc.PostgresPostcondition.Stanza, doc.TargetCluster.SystemIdentifier); stanzaErr != nil {
			return stanzaErr
		}
	}

	// 4. Schedule Postcondition
	if doc.SchedulePostcondition != nil {
		allUnits := []struct {
			name      string
			isTimer   bool
			canonical string
		}{
			{"pgsafe-backup-full.service", false, planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "full")},
			{"pgsafe-backup-diff.service", false, planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "diff")},
			{"pgsafe-backup-full.timer", true, planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "full", doc.SchedulePostcondition.FullOnCalendar)},
			{"pgsafe-backup-diff.timer", true, planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "diff", doc.SchedulePostcondition.DiffOnCalendar)},
		}

		for _, u := range allUnits {
			p := filepath.Join(SystemdUnitsDir, u.name)
			snap, err := SnapshotFile(p)
			if err != nil || !snap.Exists {
				return &ApplyError{
					Code:    "schedule_postcondition_unmet",
					Message: fmt.Sprintf("systemd unit file %s is missing", p),
				}
			}
			if snap.Mode.Perm() != 0644 {
				return &ApplyError{
					Code:    "schedule_postcondition_unmet",
					Message: fmt.Sprintf("systemd unit file %s has invalid permissions %04o (expected 0644)", p, snap.Mode.Perm()),
				}
			}
			expUID, uidErr := e.lookupExpectedUID("root")
			if uidErr != nil || snap.UID != expUID {
				return &ApplyError{
					Code:    "schedule_postcondition_unmet",
					Message: fmt.Sprintf("systemd unit file %s has invalid owner UID %d (expected %d/root)", p, snap.UID, expUID),
				}
			}
			expGID, gidErr := e.lookupExpectedGID("root")
			if gidErr != nil || snap.GID != expGID {
				return &ApplyError{
					Code:    "schedule_postcondition_unmet",
					Message: fmt.Sprintf("systemd unit file %s has invalid group GID %d (expected %d/root)", p, snap.GID, expGID),
				}
			}
			if !bytes.Equal(snap.Content, []byte(u.canonical)) {
				return &ApplyError{
					Code:    "schedule_postcondition_unmet",
					Message: fmt.Sprintf("systemd unit file %s does not match canonical schedule content", p),
				}
			}

			if provErr := e.verifySystemdUnitProvenance(ctx, u.name, p); provErr != nil {
				return &ApplyError{
					Code:    "schedule_postcondition_unmet",
					Message: provErr.Message,
				}
			}

			if u.isTimer && e.Runner != nil {
				resEn, errEn := e.Runner.Run(ctx, "systemctl", "is-enabled", u.name)
				resAct, errAct := e.Runner.Run(ctx, "systemctl", "is-active", u.name)
				enOut := strings.TrimSpace(string(resEn.Stdout))
				actOut := strings.TrimSpace(string(resAct.Stdout))
				if errEn != nil || errAct != nil || enOut != "enabled" || actOut != "active" {
					return &ApplyError{
						Code:    "schedule_postcondition_unmet",
						Message: fmt.Sprintf("timer %s is not enabled and active (is-enabled=%s, is-active=%s)", u.name, enOut, actOut),
					}
				}
			}

			if e.Runner != nil {
				showRes, showErr := e.Runner.Run(ctx, "systemctl", "show", u.name, "--property=NeedDaemonReload")
				if showErr != nil || showRes.ExitCode != 0 {
					return &ApplyError{
						Code:    "schedule_postcondition_unmet",
						Message: fmt.Sprintf("systemctl show NeedDaemonReload failed for unit %s (exit %d): %v", u.name, showRes.ExitCode, showErr),
					}
				}
				lines := strings.Split(string(showRes.Stdout), "\n")
				var countNeed int
				var needVal string
				for _, l := range lines {
					l = strings.TrimSpace(l)
					if strings.HasPrefix(l, "NeedDaemonReload=") {
						countNeed++
						needVal = strings.TrimSpace(strings.TrimPrefix(l, "NeedDaemonReload="))
					}
				}
				if countNeed != 1 {
					return &ApplyError{
						Code:    "schedule_postcondition_unmet",
						Message: fmt.Sprintf("systemctl show for unit %s expected exactly 1 NeedDaemonReload property, found %d", u.name, countNeed),
					}
				}
				if needVal != "no" {
					return &ApplyError{
						Code:    "systemd_daemon_reload_required",
						Message: fmt.Sprintf("systemd unit %s has NeedDaemonReload=%q (expected exact 'no'); manager has stale unit definition", u.name, needVal),
					}
				}
			}
		}
	}

	return nil
}
