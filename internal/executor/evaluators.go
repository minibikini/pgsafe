package executor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/planner"
)

type PreconditionState string

const (
	PreconditionPending          PreconditionState = "pending"
	PreconditionAlreadySatisfied PreconditionState = "already_satisfied"
	PreconditionConflict         PreconditionState = "conflict"
)

type PreconditionResult struct {
	State  PreconditionState
	Reason string
}

func checkFileState(path string, desiredBytes []byte, desiredOwner, desiredGroup, desiredPerms string, before domain.FileState) PreconditionResult {
	snap, err := SnapshotFile(path)
	if err != nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("cannot inspect file %s: %v", path, err),
		}
	}

	if snap.Exists {
		actualPerms := fmt.Sprintf("%04o", snap.Mode.Perm())
		contentMatches := bytes.Equal(snap.Content, desiredBytes)

		actualOwner := ""
		actualGroup := ""
		if desiredOwner != "" {
			if expUID, uidErr := LookupUID(desiredOwner); uidErr == nil && snap.UID == expUID {
				actualOwner = desiredOwner
			}
		}
		if desiredGroup != "" {
			if expGID, gidErr := LookupGID(desiredGroup); gidErr == nil && snap.GID == expGID {
				actualGroup = desiredGroup
			}
		}

		// Exact match of desired bytes + desired metadata -> ALREADY_SATISFIED
		if contentMatches && actualPerms == desiredPerms && (desiredOwner == "" || actualOwner == desiredOwner) && (desiredGroup == "" || actualGroup == desiredGroup) {
			return PreconditionResult{State: PreconditionAlreadySatisfied}
		}

		// Desired bytes match, but metadata differs -> PENDING (metadata repair)
		if contentMatches {
			return PreconditionResult{
				State:  PreconditionPending,
				Reason: "metadata repair required",
			}
		}

		// Check if current matches exact Before state
		if before.Exists {
			actualHash := HashString(string(snap.Content))
			if actualHash == before.SHA256 && actualPerms == before.Permissions {
				return PreconditionResult{State: PreconditionPending}
			}
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("file %s modified externally: expected hash %s, found %s", path, before.SHA256, actualHash),
			}
		}

		// File exists but was expected to not exist (and doesn't match desired)
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("file %s exists unexpectedly", path),
		}
	}

	// File does NOT exist:
	if !before.Exists {
		return PreconditionResult{State: PreconditionPending}
	}

	// File was expected to exist according to Before, but is absent
	return PreconditionResult{
		State:  PreconditionConflict,
		Reason: fmt.Sprintf("file %s does not exist, expected hash %s", path, before.SHA256),
	}
}

func (e *Executor) evaluatePackageInstall(ctx context.Context, op domain.Operation) PreconditionResult {
	res, err := e.Runner.Run(ctx, "dpkg", "-s", op.Package.Name)
	if err == nil && res.ExitCode == 0 && strings.Contains(string(res.Stdout), "Status: install ok installed") {
		return PreconditionResult{State: PreconditionAlreadySatisfied}
	}
	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) evaluateFileWrite(ctx context.Context, op domain.Operation, doc domain.PlanDocument) PreconditionResult {
	desiredBytes := []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster))
	return checkFileState(op.File.Path, desiredBytes, op.File.Owner, op.File.Group, op.File.Permissions, op.File.Before)
}

func (e *Executor) evaluatePostgresConfigWrite(ctx context.Context, op domain.Operation, doc domain.PlanDocument) PreconditionResult {
	desiredBytes := []byte(planner.GeneratePostgresConf(doc.PostgresPostcondition.Stanza))
	return checkFileState(op.PostgresConfig.Path, desiredBytes, op.PostgresConfig.Owner, op.PostgresConfig.Group, op.PostgresConfig.Permissions, op.PostgresConfig.Before)
}

func (e *Executor) evaluateSecretMaterialize(ctx context.Context, op domain.Operation, envGetter func(string) string) PreconditionResult {
	if envGetter == nil {
		envGetter = os.Getenv
	}
	var keyVal, secVal string
	for _, b := range op.SecretMaterialize.Bindings {
		val := envGetter(b.SourceEnv)
		if val == "" {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("source environment variable %s is empty", b.SourceEnv),
			}
		}
		if HashString(val) != b.SourceFingerprint {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("source environment variable %s rotated (fingerprint mismatch)", b.SourceEnv),
			}
		}
		if b.TargetKey == "repo1-s3-key" {
			keyVal = val
		}
		if b.TargetKey == "repo1-s3-key-secret" {
			secVal = val
		}
	}
	desiredBytes := []byte(fmt.Sprintf("[global]\nrepo1-s3-key=%s\nrepo1-s3-key-secret=%s\n", keyVal, secVal))
	return checkFileState(op.SecretMaterialize.Path, desiredBytes, op.SecretMaterialize.Owner, op.SecretMaterialize.Group, op.SecretMaterialize.Permissions, op.SecretMaterialize.Before)
}

func (e *Executor) evaluateSecretRemove(ctx context.Context, op domain.Operation) PreconditionResult {
	snap, err := SnapshotFile(op.SecretRemove.Path)
	if err != nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("cannot inspect %s: %v", op.SecretRemove.Path, err),
		}
	}
	if !snap.Exists {
		return PreconditionResult{State: PreconditionAlreadySatisfied}
	}
	actualHash := HashString(string(snap.Content))
	if op.SecretRemove.Before.Exists && actualHash == op.SecretRemove.Before.SHA256 {
		return PreconditionResult{State: PreconditionPending}
	}
	return PreconditionResult{
		State:  PreconditionConflict,
		Reason: fmt.Sprintf("secret file %s modified before removal: expected %s, found %s", op.SecretRemove.Path, op.SecretRemove.Before.SHA256, actualHash),
	}
}

func (e *Executor) evaluateStanzaCreate(ctx context.Context, op domain.Operation) PreconditionResult {
	res, err := e.Runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+op.Stanza.Stanza, "info", "--output=json")
	if err == nil && res.ExitCode == 0 {
		if strings.Contains(string(res.Stdout), op.Stanza.TargetSystemIdentifier) {
			return PreconditionResult{State: PreconditionAlreadySatisfied}
		}
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("stanza %s exists with different system_identifier", op.Stanza.Stanza),
		}
	}
	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) evaluateSystemdUnitWrite(ctx context.Context, op domain.Operation, doc domain.PlanDocument) PreconditionResult {
	targetPath := filepath.Join(SystemdUnitsDir, op.Systemd.UnitName)
	var desiredUnit string
	switch op.Systemd.UnitName {
	case "pgsafe-backup-full.service":
		desiredUnit = planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "full")
	case "pgsafe-backup-diff.service":
		desiredUnit = planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "diff")
	case "pgsafe-backup-full.timer":
		desiredUnit = planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "full", doc.SchedulePostcondition.FullOnCalendar)
	case "pgsafe-backup-diff.timer":
		desiredUnit = planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "diff", doc.SchedulePostcondition.DiffOnCalendar)
	}
	return checkFileState(targetPath, []byte(desiredUnit), "root", "root", "0644", op.Systemd.Before)
}

func (e *Executor) evaluateSystemdDaemonReload(ctx context.Context, op domain.Operation) PreconditionResult {
	// Idempotent barrier: always execute when reached
	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) evaluateSystemdUnitEnableStart(ctx context.Context, op domain.Operation) PreconditionResult {
	unitName := op.Systemd.UnitName
	resEn, errEn := e.Runner.Run(ctx, "systemctl", "is-enabled", unitName)
	resAct, errAct := e.Runner.Run(ctx, "systemctl", "is-active", unitName)

	enOut := strings.TrimSpace(string(resEn.Stdout))
	actOut := strings.TrimSpace(string(resAct.Stdout))

	if enOut == "masked" {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("systemd unit %s is masked", unitName),
		}
	}

	if errEn == nil && errAct == nil && enOut == "enabled" && actOut == "active" {
		return PreconditionResult{State: PreconditionAlreadySatisfied}
	}

	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) evaluateServiceAction(ctx context.Context, op domain.Operation, target domain.ClusterIdentifier, doc domain.PlanDocument) PreconditionResult {
	if doc.PostgresPostcondition == nil {
		return PreconditionResult{State: PreconditionPending}
	}

	expectedValues := make(map[string]string)
	for _, s := range doc.PostgresPostcondition.Settings {
		expectedValues[s.Name] = s.Value
	}

	settingSources := make(map[string]domain.SettingSourceFact)

	if e.Discoverer != nil {
		facts, err := e.Discoverer.Discover(ctx)
		if err == nil && facts.Postgres.SettingSources != nil {
			settingSources = facts.Postgres.SettingSources
		}
	}

	if len(settingSources) == 0 && e.Connector != nil {
		connStr := fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable", target.SocketDirectory, target.Port)
		connCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		conn, err := e.Connector(connCtx, connStr)
		if err == nil && conn != nil {
			defer func() { _ = conn.Close(ctx) }()
			for _, param := range []string{"wal_level", "archive_mode", "archive_command"} {
				var name, val, src, srcFile string
				var srcLine int
				q := fmt.Sprintf("SELECT name, setting, source, COALESCE(sourcefile, ''), COALESCE(sourceline, 0) FROM pg_settings WHERE name = '%s';", param)
				if err := conn.QueryRow(ctx, q).Scan(&name, &val, &src, &srcFile, &srcLine); err == nil {
					settingSources[param] = domain.SettingSourceFact{
						Name:       name,
						Value:      val,
						Source:     src,
						SourceFile: srcFile,
						SourceLine: srcLine,
					}
				}
			}
		}
	}

	if len(settingSources) == 0 {
		return PreconditionResult{State: PreconditionPending}
	}

	allMatch := true
	for name, expVal := range expectedValues {
		src, ok := settingSources[name]
		if !ok || src.SourceFile != doc.PostgresPostcondition.ConfigPath || strings.Trim(strings.TrimSpace(src.Value), "'\"") != expVal {
			allMatch = false
			break
		}
	}
	if allMatch {
		return PreconditionResult{State: PreconditionAlreadySatisfied}
	}
	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) evaluatePrecondition(ctx context.Context, op domain.Operation, doc domain.PlanDocument, envGetter func(string) string) PreconditionResult {
	switch op.Kind {
	case domain.OpPackageInstall:
		return e.evaluatePackageInstall(ctx, op)
	case domain.OpFileWrite:
		return e.evaluateFileWrite(ctx, op, doc)
	case domain.OpPostgresConfigWrite:
		return e.evaluatePostgresConfigWrite(ctx, op, doc)
	case domain.OpSecretMaterialize:
		return e.evaluateSecretMaterialize(ctx, op, envGetter)
	case domain.OpSecretRemove:
		return e.evaluateSecretRemove(ctx, op)
	case domain.OpStanzaCreate:
		return e.evaluateStanzaCreate(ctx, op)
	case domain.OpSystemdUnitWrite:
		return e.evaluateSystemdUnitWrite(ctx, op, doc)
	case domain.OpSystemdDaemonReload:
		return e.evaluateSystemdDaemonReload(ctx, op)
	case domain.OpSystemdUnitEnableStart:
		return e.evaluateSystemdUnitEnableStart(ctx, op)
	case domain.OpServiceRestart, domain.OpServiceReload:
		return e.evaluateServiceAction(ctx, op, doc.TargetCluster, doc)
	default:
		return PreconditionResult{State: PreconditionPending}
	}
}
