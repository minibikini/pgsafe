package executor

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/pgbackrest"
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

func DefaultLookupUID(name string) (int, error) {
	if name == "root" {
		return 0, nil
	}
	return LookupUID(name)
}

func DefaultLookupGID(name string) (int, error) {
	if name == "root" {
		return 0, nil
	}
	return LookupGID(name)
}

func (e *Executor) lookupExpectedUID(name string) (int, error) {
	if e != nil && e.LookupUID != nil {
		return e.LookupUID(name)
	}
	return DefaultLookupUID(name)
}

func (e *Executor) lookupExpectedGID(name string) (int, error) {
	if e != nil && e.LookupGID != nil {
		return e.LookupGID(name)
	}
	return DefaultLookupGID(name)
}

func (e *Executor) checkFileState(path string, desiredBytes []byte, desiredOwner, desiredGroup, desiredPerms string, before domain.FileState) PreconditionResult {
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

		ownerMatches := true
		if desiredOwner != "" {
			expUID, uidErr := e.lookupExpectedUID(desiredOwner)
			ownerMatches = (uidErr == nil && snap.UID == expUID)
		}
		groupMatches := true
		if desiredGroup != "" {
			expGID, gidErr := e.lookupExpectedGID(desiredGroup)
			groupMatches = (gidErr == nil && snap.GID == expGID)
		}

		// Exact match of desired bytes + desired metadata -> ALREADY_SATISFIED
		if contentMatches && actualPerms == desiredPerms && ownerMatches && groupMatches {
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
			matchHash := (actualHash == before.SHA256)
			matchPerms := (actualPerms == before.Permissions)

			expUID, uidErr := e.lookupExpectedUID(before.Owner)
			matchOwner := (uidErr == nil && snap.UID == expUID)

			expGID, gidErr := e.lookupExpectedGID(before.Group)
			matchGroup := (gidErr == nil && snap.GID == expGID)

			if matchHash && matchPerms && matchOwner && matchGroup {
				return PreconditionResult{State: PreconditionPending}
			}
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("file %s modified externally: expected (hash=%s, perms=%s, owner=%s, group=%s), found (hash=%s, perms=%s, uid=%d, gid=%d)", path, before.SHA256, before.Permissions, before.Owner, before.Group, actualHash, actualPerms, snap.UID, snap.GID),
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
	if e.Runner == nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: "runner is nil for package inspection",
		}
	}
	if op.Package == nil || op.Package.Name == "" {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: "package operation details missing",
		}
	}

	res, err := e.Runner.Run(ctx, "dpkg", "-s", op.Package.Name)
	if err != nil {
		exitErr, ok := exec.AsExitError(err)
		if !ok || res.ExitCode != exitErr.ExitCode() {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("dpkg inspection process/execution error for %s: %v", op.Package.Name, err),
			}
		}
	}

	combined := string(res.Stdout) + "\n" + string(res.Stderr)

	// Parse exact "Status:" field lines in stdout
	var statusLineCount int
	var exactStatus string
	for _, l := range strings.Split(string(res.Stdout), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "Status:") {
			statusLineCount++
			exactStatus = l
		}
	}

	// State 1: Exit code 0 -> Must have exactly one Status field equal to "Status: install ok installed"
	if res.ExitCode == 0 {
		if statusLineCount == 1 && exactStatus == "Status: install ok installed" {
			return PreconditionResult{State: PreconditionAlreadySatisfied}
		}
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("dpkg reported exit 0 for %s but Status field is not cleanly installed (count=%d, status=%q)", op.Package.Name, statusLineCount, exactStatus),
		}
	}

	// State 2: Exit code 1 -> Must prove package absence
	if res.ExitCode == 1 {
		if strings.Contains(combined, "is not installed") || (statusLineCount == 1 && (strings.Contains(exactStatus, "not-installed") || strings.Contains(exactStatus, "deinstall ok"))) {
			return PreconditionResult{State: PreconditionPending}
		}
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("dpkg exited 1 for %s but output does not prove package absence: %s", op.Package.Name, strings.TrimSpace(combined)),
		}
	}

	// State 3: Any unexpected exit code -> CONFLICT
	return PreconditionResult{
		State:  PreconditionConflict,
		Reason: fmt.Sprintf("dpkg inspection unexpected exit code %d for %s (output: %s)", res.ExitCode, op.Package.Name, strings.TrimSpace(combined)),
	}
}

func (e *Executor) evaluateFileWrite(ctx context.Context, op domain.Operation, doc domain.PlanDocument) PreconditionResult {
	desiredBytes := []byte(planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster))
	return e.checkFileState(op.File.Path, desiredBytes, op.File.Owner, op.File.Group, op.File.Permissions, op.File.Before)
}

func (e *Executor) evaluatePostgresConfigWrite(ctx context.Context, op domain.Operation, doc domain.PlanDocument) PreconditionResult {
	desiredBytes := []byte(planner.GeneratePostgresConf(doc.PostgresPostcondition.Stanza))
	return e.checkFileState(op.PostgresConfig.Path, desiredBytes, op.PostgresConfig.Owner, op.PostgresConfig.Group, op.PostgresConfig.Permissions, op.PostgresConfig.Before)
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
		if strings.ContainsAny(val, "\r\n\x00") {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("source environment variable %s contains forbidden control characters", b.SourceEnv),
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
	return e.checkFileState(op.SecretMaterialize.Path, desiredBytes, op.SecretMaterialize.Owner, op.SecretMaterialize.Group, op.SecretMaterialize.Permissions, op.SecretMaterialize.Before)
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
	if !op.SecretRemove.Before.Exists {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("secret file %s exists unexpectedly", op.SecretRemove.Path),
		}
	}
	actualHash := HashString(string(snap.Content))
	actualPerms := fmt.Sprintf("%04o", snap.Mode.Perm())
	matchHash := (actualHash == op.SecretRemove.Before.SHA256)
	matchPerms := (actualPerms == op.SecretRemove.Before.Permissions)
	expUID, uidErr := e.lookupExpectedUID(op.SecretRemove.Before.Owner)
	matchOwner := (uidErr == nil && snap.UID == expUID)

	expGID, gidErr := e.lookupExpectedGID(op.SecretRemove.Before.Group)
	matchGroup := (gidErr == nil && snap.GID == expGID)

	if matchHash && matchPerms && matchOwner && matchGroup {
		return PreconditionResult{State: PreconditionPending}
	}
	return PreconditionResult{
		State:  PreconditionConflict,
		Reason: fmt.Sprintf("secret file %s modified before removal: expected (hash=%s, perms=%s, owner=%s, group=%s), found (hash=%s, perms=%s, uid=%d, gid=%d)", op.SecretRemove.Path, op.SecretRemove.Before.SHA256, op.SecretRemove.Before.Permissions, op.SecretRemove.Before.Owner, op.SecretRemove.Before.Group, actualHash, actualPerms, snap.UID, snap.GID),
	}
}

func parseDpkgConffileMD5(stdout string, targetPath string) (string, bool) {
	lines := strings.Split(stdout, "\n")
	inConffiles := false
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(l, "Conffiles:") {
			inConffiles = true
			continue
		}
		if inConffiles {
			if len(l) > 0 && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
				// End of Conffiles block
				break
			}
			parts := strings.Fields(trimmed)
			if len(parts) >= 2 {
				if parts[0] == targetPath || parts[0] == domain.DefaultPgBackRestConfPath || (filepath.Base(parts[0]) == filepath.Base(targetPath) && targetPath != domain.DefaultPgBackRestConfPath) {
					return parts[1], true
				}
			}
		}
	}
	return "", false
}

func (e *Executor) evaluatePgBackRestDefaultConfigRemove(ctx context.Context, op domain.Operation) PreconditionResult {
	if op.DefaultConfigRemove == nil || op.DefaultConfigRemove.Path == "" {
		return PreconditionResult{State: PreconditionConflict, Reason: "missing default config remove operation payload"}
	}
	targetPath := op.DefaultConfigRemove.Path
	if targetPath != domain.DefaultPgBackRestConfPath {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("invalid default config remove path %q: only %q is permitted", targetPath, domain.DefaultPgBackRestConfPath),
		}
	}

	snap, err := SnapshotFile(targetPath)
	if err != nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("failed to snapshot %s: %v", targetPath, err),
		}
	}

	// 1. Absent on disk -> already satisfied
	if !snap.Exists {
		return PreconditionResult{State: PreconditionAlreadySatisfied}
	}

	// 2. File exists on disk: authoritative provenance check via dpkg metadata
	if e.Runner == nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: "cannot inspect dpkg conffile metadata: runner is nil",
		}
	}

	res, runErr := e.Runner.Run(ctx, "dpkg", "-s", "pgbackrest")
	if runErr != nil || res.ExitCode != 0 {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("cannot prove provenance of %s: dpkg inspection failed (code %d): %v", targetPath, res.ExitCode, runErr),
		}
	}

	expectedMD5, found := parseDpkgConffileMD5(string(res.Stdout), targetPath)
	if !found || expectedMD5 == "" {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("cannot prove provenance of %s: file not found in dpkg package conffiles", targetPath),
		}
	}

	data, readErr := os.ReadFile(targetPath)
	if readErr != nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("cannot read %s to verify conffile md5: %v", targetPath, readErr),
		}
	}

	actualMD5 := fmt.Sprintf("%x", md5.Sum(data))
	if actualMD5 != expectedMD5 {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("cannot remove %s: modified from package default (expected md5 %s, found %s)", targetPath, expectedMD5, actualMD5),
		}
	}

	// Positively proven untouched vendor default
	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) evaluateStanzaCreate(ctx context.Context, op domain.Operation) PreconditionResult {
	if op.Stanza == nil {
		return PreconditionResult{State: PreconditionConflict, Reason: "missing stanza operation payload"}
	}
	targetStanza := op.Stanza.Stanza
	expectedSysID := op.Stanza.TargetSystemIdentifier

	res, err := e.Runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+targetStanza, "info", "--output=json")
	if err != nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("failed running pgbackrest info: %v (stderr: %s)", err, string(res.Stderr)),
		}
	}
	if res.ExitCode != 0 {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("pgbackrest info failed (exit code %d): %s", res.ExitCode, string(res.Stderr)),
		}
	}

	var stanzas []pgbackrest.StanzaInfo
	if err := json.Unmarshal(res.Stdout, &stanzas); err != nil {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("malformed pgbackrest info JSON: %v", err),
		}
	}

	for _, s := range stanzas {
		if s.Name != targetStanza {
			continue
		}
		if s.Status.Code == 1 {
			// Documented missing stanza path
			return PreconditionResult{State: PreconditionPending}
		}
		if s.Status.Code == 0 || s.Status.Code == 2 {
			if stanzaErr := e.verifyStanzaPostcondition(ctx, targetStanza, expectedSysID); stanzaErr != nil {
				return PreconditionResult{
					State:  PreconditionConflict,
					Reason: stanzaErr.Message,
				}
			}
			return PreconditionResult{State: PreconditionAlreadySatisfied}
		}

		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("stanza %s in unexpected status code %d: %s", targetStanza, s.Status.Code, s.Status.Message),
		}
	}

	return PreconditionResult{
		State:  PreconditionConflict,
		Reason: fmt.Sprintf("target stanza %s absence not proven via documented status.code=1 in pgbackrest info (stanzas in repo: %d)", targetStanza, len(stanzas)),
	}
}

func (e *Executor) verifyStanzaPostcondition(ctx context.Context, targetStanza, expectedSysID string) *ApplyError {
	if e.Runner == nil {
		return &ApplyError{
			Code:    "stanza_verification_failed",
			Message: "cannot verify pgbackrest stanza: runner is nil",
		}
	}

	res, err := e.Runner.Run(ctx, "runuser", "-u", "postgres", "--", "pgbackrest", "--stanza="+targetStanza, "info", "--output=json")
	if err != nil {
		return &ApplyError{
			Code:    "stanza_verification_failed",
			Message: fmt.Sprintf("failed running pgbackrest info: %v", err),
		}
	}
	if res.ExitCode != 0 {
		return &ApplyError{
			Code:    "stanza_verification_failed",
			Message: fmt.Sprintf("pgbackrest info failed (exit code %d): %s", res.ExitCode, string(res.Stderr)),
		}
	}

	var stanzas []pgbackrest.StanzaInfo
	if err := json.Unmarshal(res.Stdout, &stanzas); err != nil {
		return &ApplyError{
			Code:    "stanza_verification_failed",
			Message: fmt.Sprintf("malformed pgbackrest info JSON: %v", err),
		}
	}

	for _, s := range stanzas {
		if s.Name != targetStanza {
			continue
		}
		if s.Status.Code != 0 && s.Status.Code != 2 {
			return &ApplyError{
				Code:    "stanza_postcondition_unmet",
				Message: fmt.Sprintf("stanza %s status code is %d (expected 0/ok or 2/no-backups): %s", targetStanza, s.Status.Code, s.Status.Message),
			}
		}
		if len(s.DB) == 0 {
			return &ApplyError{
				Code:    "stanza_postcondition_unmet",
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
		if latestDB == nil || latestDB.SystemID.String() != expectedSysID {
			actualID := "unknown"
			if latestDB != nil {
				actualID = latestDB.SystemID.String()
			}
			return &ApplyError{
				Code:    "stanza_postcondition_unmet",
				Message: fmt.Sprintf("stanza %s system_identifier mismatch: expected %s, found %s", targetStanza, expectedSysID, actualID),
			}
		}
		return nil
	}

	return &ApplyError{
		Code:    "stanza_postcondition_unmet",
		Message: fmt.Sprintf("target stanza %s not found in pgbackrest info", targetStanza),
	}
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
	return e.checkFileState(targetPath, []byte(desiredUnit), "root", "root", "0644", op.Systemd.Before)
}

func (e *Executor) evaluateSystemdDaemonReload(ctx context.Context, op domain.Operation) PreconditionResult {
	// Idempotent barrier: always execute when reached
	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) verifySystemdUnitProvenance(ctx context.Context, unitName string, expectedPath string) *ApplyError {
	if e.Runner == nil {
		return &ApplyError{
			Code:    "systemd_verification_failed",
			Message: fmt.Sprintf("cannot verify unit %s provenance: command runner is nil", unitName),
		}
	}

	showRes, showErr := e.Runner.Run(ctx, "systemctl", "show", unitName, "--property=FragmentPath,DropInPaths")
	if showErr != nil || showRes.ExitCode != 0 {
		return &ApplyError{
			Code:    "systemd_verification_failed",
			Message: fmt.Sprintf("systemctl show failed for unit %s (exit code %d): %v", unitName, showRes.ExitCode, showErr),
		}
	}

	lines := strings.Split(string(showRes.Stdout), "\n")
	var foundFrag, foundDrop bool
	var fragPath, dropIns string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "FragmentPath=") {
			foundFrag = true
			fragPath = strings.TrimPrefix(line, "FragmentPath=")
		}
		if strings.HasPrefix(line, "DropInPaths=") {
			foundDrop = true
			dropIns = strings.TrimSpace(strings.TrimPrefix(line, "DropInPaths="))
		}
	}

	if !foundFrag {
		return &ApplyError{
			Code:    "systemd_verification_failed",
			Message: fmt.Sprintf("systemctl show for unit %s missing FragmentPath property", unitName),
		}
	}
	if fragPath == "" {
		return &ApplyError{
			Code:    "systemd_verification_failed",
			Message: fmt.Sprintf("systemctl show for unit %s has empty FragmentPath", unitName),
		}
	}
	if fragPath != expectedPath {
		return &ApplyError{
			Code:    "systemd_verification_failed",
			Message: fmt.Sprintf("unit %s FragmentPath=%q does not match expected %q", unitName, fragPath, expectedPath),
		}
	}

	if !foundDrop {
		return &ApplyError{
			Code:    "systemd_verification_failed",
			Message: fmt.Sprintf("systemctl show for unit %s missing DropInPaths property", unitName),
		}
	}
	if dropIns != "" {
		return &ApplyError{
			Code:    "systemd_verification_failed",
			Message: fmt.Sprintf("unit %s has active drop-in overrides (%s); manual resolution required", unitName, dropIns),
		}
	}

	return nil
}

func (e *Executor) evaluateSystemdUnitEnableStart(ctx context.Context, op domain.Operation, doc domain.PlanDocument) PreconditionResult {
	unitName := op.Systemd.UnitName
	var timerName, serviceName string
	var timerCanonical, serviceCanonical string
	switch unitName {
	case "pgsafe-backup-full.timer":
		timerName = "pgsafe-backup-full.timer"
		serviceName = "pgsafe-backup-full.service"
		timerCanonical = planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "full", doc.SchedulePostcondition.FullOnCalendar)
		serviceCanonical = planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "full")
	case "pgsafe-backup-diff.timer":
		timerName = "pgsafe-backup-diff.timer"
		serviceName = "pgsafe-backup-diff.service"
		timerCanonical = planner.GenerateBackupTimerContent(doc.SchedulePostcondition.Stanza, "diff", doc.SchedulePostcondition.DiffOnCalendar)
		serviceCanonical = planner.GenerateBackupServiceContent(doc.SchedulePostcondition.Stanza, "diff")
	default:
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("unsupported unit for enable_start: %s", unitName),
		}
	}

	for _, check := range []struct {
		name      string
		canonical string
	}{
		{timerName, timerCanonical},
		{serviceName, serviceCanonical},
	} {
		p := filepath.Join(SystemdUnitsDir, check.name)
		snap, err := SnapshotFile(p)
		if err != nil || !snap.Exists {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("unit file %s must exist before enable", p),
			}
		}
		if snap.Mode.Perm() != 0644 {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("unit file %s has invalid permissions %04o (expected 0644)", p, snap.Mode.Perm()),
			}
		}
		expUID, uidErr := e.lookupExpectedUID("root")
		if uidErr != nil || snap.UID != expUID {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("unit file %s has invalid owner UID %d (expected %d/root)", p, snap.UID, expUID),
			}
		}
		expGID, gidErr := e.lookupExpectedGID("root")
		if gidErr != nil || snap.GID != expGID {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("unit file %s has invalid group GID %d (expected %d/root)", p, snap.GID, expGID),
			}
		}
		if !bytes.Equal(snap.Content, []byte(check.canonical)) {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: fmt.Sprintf("unit file %s content does not match canonical schedule postcondition", p),
			}
		}

		if provErr := e.verifySystemdUnitProvenance(ctx, check.name, p); provErr != nil {
			return PreconditionResult{
				State:  PreconditionConflict,
				Reason: provErr.Message,
			}
		}
	}

	st, reason := e.classifyTimerRuntimeState(ctx, unitName)
	if st == PreconditionConflict {
		return PreconditionResult{State: PreconditionConflict, Reason: reason}
	}
	if st == PreconditionAlreadySatisfied {
		return PreconditionResult{State: PreconditionAlreadySatisfied}
	}
	return PreconditionResult{State: PreconditionPending}
}

func (e *Executor) classifyTimerRuntimeState(ctx context.Context, timerName string) (PreconditionState, string) {
	if e.Runner == nil {
		return PreconditionConflict, fmt.Sprintf("cannot inspect timer %s: runner is nil", timerName)
	}

	resEn, errEn := e.Runner.Run(ctx, "systemctl", "is-enabled", timerName)
	resAct, errAct := e.Runner.Run(ctx, "systemctl", "is-active", timerName)

	enOut := strings.TrimSpace(string(resEn.Stdout))
	actOut := strings.TrimSpace(string(resAct.Stdout))

	if strings.Contains(enOut, "masked") {
		return PreconditionConflict, fmt.Sprintf("systemd unit %s is masked (%s); manual unmask required", timerName, enOut)
	}

	if enOut == "not-found" || resEn.ExitCode == 4 || (resEn.ExitCode == 1 && enOut == "" && strings.Contains(string(resEn.Stderr), "No such file or directory")) {
		return PreconditionPending, "not-found"
	}

	if errEn != nil && resEn.ExitCode != 1 && resEn.ExitCode != 0 {
		return PreconditionConflict, fmt.Sprintf("systemctl is-enabled failed for unit %s (exit %d): %v", timerName, resEn.ExitCode, errEn)
	}
	if errAct != nil && resAct.ExitCode != 0 && resAct.ExitCode != 3 && resAct.ExitCode != 1 {
		return PreconditionConflict, fmt.Sprintf("systemctl is-active failed for unit %s (exit %d): %v", timerName, resAct.ExitCode, errAct)
	}

	if errEn == nil && errAct == nil && enOut == "enabled" && actOut == "active" {
		return PreconditionAlreadySatisfied, ""
	}

	// Strictly allowed PENDING states:
	if (enOut == "disabled" || enOut == "indirect") && (actOut == "inactive" || actOut == "failed") {
		return PreconditionPending, ""
	}
	if enOut == "enabled" && (actOut == "inactive" || actOut == "failed") {
		return PreconditionPending, ""
	}

	return PreconditionConflict, fmt.Sprintf("unexpected systemd runtime state for %s: is-enabled=%s, is-active=%s", timerName, enOut, actOut)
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
	var inspectErr error

	if e.Discoverer != nil {
		facts, err := e.Discoverer.Discover(ctx)
		if err == nil && facts.Postgres.SettingSources != nil {
			settingSources = facts.Postgres.SettingSources
		} else {
			inspectErr = err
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
				} else {
					inspectErr = err
				}
			}
		} else {
			inspectErr = err
		}
	}

	// Fail-closed (R11): If inspection failed to read settings, do NOT allow blind restart!
	if len(settingSources) < 3 {
		return PreconditionResult{
			State:  PreconditionConflict,
			Reason: fmt.Sprintf("failed inspecting PostgreSQL pg_settings before restart: %v", inspectErr),
		}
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
	case domain.OpPgBackRestDefaultConfigRemove:
		return e.evaluatePgBackRestDefaultConfigRemove(ctx, op)
	case domain.OpStanzaCreate:
		return e.evaluateStanzaCreate(ctx, op)
	case domain.OpSystemdUnitWrite:
		return e.evaluateSystemdUnitWrite(ctx, op, doc)
	case domain.OpSystemdDaemonReload:
		return e.evaluateSystemdDaemonReload(ctx, op)
	case domain.OpSystemdUnitEnableStart:
		return e.evaluateSystemdUnitEnableStart(ctx, op, doc)
	case domain.OpServiceRestart, domain.OpServiceReload:
		return e.evaluateServiceAction(ctx, op, doc.TargetCluster, doc)
	default:
		return PreconditionResult{State: PreconditionPending}
	}
}
