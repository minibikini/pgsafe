package executor

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/planner"
)

var allowedUnits = map[string]bool{
	"pgsafe-backup-full.service": true,
	"pgsafe-backup-full.timer":   true,
	"pgsafe-backup-diff.service": true,
	"pgsafe-backup-diff.timer":   true,
}

var allowedPgSettings = map[string]bool{
	"wal_level":       true,
	"archive_mode":    true,
	"archive_command": true,
}

var (
	stanzaRegex      = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,63}$`)
	sha256Regex      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	s3BucketRegex    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	systemIDRegex    = regexp.MustCompile(`^[0-9]{1,30}$`)
	clusterNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,63}$`)
	serviceUnitRegex = regexp.MustCompile(`^[a-zA-Z0-9_@.-]{1,128}\.service$`)
	posixPathRegex   = regexp.MustCompile(`^/[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)*$`)
	usernameRegex    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	permsRegex       = regexp.MustCompile(`^0[0-7]{3}$`)
)

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func validateFileStateBefore(before domain.FileState, opID string) *ApplyError {
	if !before.Exists {
		return nil
	}
	if !sha256Regex.MatchString(before.SHA256) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("op %s: before.sha256 %q is not a valid 64-character hex SHA-256", opID, before.SHA256),
		}
	}
	if !permsRegex.MatchString(before.Permissions) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("op %s: before.permissions %q is not a valid 4-digit octal permission", opID, before.Permissions),
		}
	}
	if before.Owner == "" || !usernameRegex.MatchString(before.Owner) || hasControlChars(before.Owner) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("op %s: before.owner %q is not a valid username", opID, before.Owner),
		}
	}
	if before.Group == "" || !usernameRegex.MatchString(before.Group) || hasControlChars(before.Group) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("op %s: before.group %q is not a valid group name", opID, before.Group),
		}
	}
	return nil
}

func ValidatePlanDocument(doc domain.PlanDocument) error {
	if doc.SchemaVersion != 2 {
		return &ApplyError{
			Code:    "plan_schema_invalid",
			Message: fmt.Sprintf("unsupported plan schema_version %d (supported: 2)", doc.SchemaVersion),
		}
	}

	// 1. Mandatory Postconditions Presence Check
	if doc.PostgresPostcondition == nil {
		return &ApplyError{
			Code:    "plan_invalid",
			Message: "plan document is missing required postgres_postcondition",
		}
	}
	if doc.RepositoryPostcondition == nil {
		return &ApplyError{
			Code:    "plan_invalid",
			Message: "plan document is missing required repository_postcondition",
		}
	}
	if doc.SchedulePostcondition == nil {
		return &ApplyError{
			Code:    "plan_invalid",
			Message: "plan document is missing required schedule_postcondition",
		}
	}

	tc := doc.TargetCluster
	if !systemIDRegex.MatchString(tc.SystemIdentifier) || hasControlChars(tc.SystemIdentifier) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid target_cluster system_identifier %q", tc.SystemIdentifier),
		}
	}
	if tc.MajorVersion < 15 || tc.MajorVersion > 18 {
		return &ApplyError{
			Code:    "plan_target_invalid",
			Message: fmt.Sprintf("plan target_cluster major version %d is not supported", tc.MajorVersion),
		}
	}
	if !clusterNameRegex.MatchString(tc.ClusterName) || hasControlChars(tc.ClusterName) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid target_cluster cluster_name %q", tc.ClusterName),
		}
	}
	if !serviceUnitRegex.MatchString(tc.ServiceUnit) || hasControlChars(tc.ServiceUnit) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid target_cluster service_unit %q", tc.ServiceUnit),
		}
	}
	if tc.ClusterUser != "postgres" || hasControlChars(tc.ClusterUser) || !usernameRegex.MatchString(tc.ClusterUser) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("target_cluster cluster_user %q is not supported (must be 'postgres')", tc.ClusterUser),
		}
	}
	if tc.DataDirectory == "" {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: "target_cluster data_directory must not be empty",
		}
	}
	cleanData := filepath.Clean(tc.DataDirectory)
	if cleanData != tc.DataDirectory || !filepath.IsAbs(tc.DataDirectory) || hasControlChars(tc.DataDirectory) || !posixPathRegex.MatchString(tc.DataDirectory) || len(tc.DataDirectory) > 255 {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid target_cluster data_directory %q", tc.DataDirectory),
		}
	}
	if tc.SocketDirectory == "" {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: "target_cluster socket_directory must not be empty",
		}
	}
	cleanSock := filepath.Clean(tc.SocketDirectory)
	if cleanSock != tc.SocketDirectory || !filepath.IsAbs(tc.SocketDirectory) || hasControlChars(tc.SocketDirectory) || !posixPathRegex.MatchString(tc.SocketDirectory) || len(tc.SocketDirectory) > 255 {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid target_cluster socket_directory %q", tc.SocketDirectory),
		}
	}
	if tc.Port < 1 || tc.Port > 65535 {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid target_cluster port %d (must be 1..65535)", tc.Port),
		}
	}

	expectedPgConfPath := fmt.Sprintf("%s/%d/%s/conf.d/99-pgsafe.conf", domain.PostgresConfigBaseDir, doc.TargetCluster.MajorVersion, doc.TargetCluster.ClusterName)

	// 1. PostgresPostcondition (Mandatory)
	if !stanzaRegex.MatchString(doc.PostgresPostcondition.Stanza) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid postcondition stanza name %q", doc.PostgresPostcondition.Stanza),
		}
	}
	cleanPostPath := filepath.Clean(doc.PostgresPostcondition.ConfigPath)
	if cleanPostPath != expectedPgConfPath {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("postcondition config path %q does not match expected %q", doc.PostgresPostcondition.ConfigPath, expectedPgConfPath),
		}
	}
	if len(doc.PostgresPostcondition.Settings) != 3 {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("expected exactly 3 postcondition settings, got %d", len(doc.PostgresPostcondition.Settings)),
		}
	}

	expectedPostValues := map[string]string{
		"wal_level":       "replica",
		"archive_mode":    "on",
		"archive_command": planner.GenerateArchiveCommand(doc.PostgresPostcondition.Stanza),
	}

	seenPost := make(map[string]bool)
	for _, s := range doc.PostgresPostcondition.Settings {
		if !allowedPgSettings[s.Name] {
			return &ApplyError{
				Code:    "plan_security_violation",
				Message: fmt.Sprintf("postcondition setting %q is not permitted", s.Name),
			}
		}
		if seenPost[s.Name] {
			return &ApplyError{
				Code:    "plan_security_violation",
				Message: fmt.Sprintf("duplicate postcondition setting %q", s.Name),
			}
		}
		seenPost[s.Name] = true

		expVal := expectedPostValues[s.Name]
		if s.Value != expVal {
			return &ApplyError{
				Code:    "plan_security_violation",
				Message: fmt.Sprintf("postcondition setting %q has value %q, expected %q", s.Name, s.Value, expVal),
			}
		}
	}

	// 2. RepositoryPostcondition (Mandatory)
	repo := doc.RepositoryPostcondition
	if !stanzaRegex.MatchString(repo.Stanza) {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("invalid repository postcondition stanza %q", repo.Stanza),
		}
	}
	if repo.RetentionFull < 1 || repo.RetentionDiff < 1 {
		return &ApplyError{
			Code:    "plan_invalid",
			Message: fmt.Sprintf("invalid retention (full=%d, diff=%d)", repo.RetentionFull, repo.RetentionDiff),
		}
	}
	switch repo.Type {
	case domain.RepoTypeS3:
		if repo.S3 == nil {
			return &ApplyError{Code: "plan_invalid", Message: "repository postcondition S3 configuration missing"}
		}
		if !s3BucketRegex.MatchString(repo.S3.Bucket) || hasControlChars(repo.S3.Bucket) {
			return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("invalid S3 bucket %q", repo.S3.Bucket)}
		}
		if hasControlChars(repo.S3.Region) || len(repo.S3.Region) > 64 {
			return &ApplyError{Code: "plan_security_violation", Message: "invalid S3 region"}
		}
		if hasControlChars(repo.S3.Endpoint) || hasControlChars(repo.S3.Prefix) {
			return &ApplyError{Code: "plan_security_violation", Message: "S3 endpoint or prefix contains forbidden control characters"}
		}
		if repo.S3.Auth != domain.S3AuthAuto && repo.S3.Auth != domain.S3AuthShared {
			return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("unauthorized S3 auth mode %q", repo.S3.Auth)}
		}
		if repo.S3.Auth == domain.S3AuthShared {
			if !sha256Regex.MatchString(repo.S3.KeyFingerprint) || !sha256Regex.MatchString(repo.S3.SecretFingerprint) {
				return &ApplyError{
					Code:    "plan_security_violation",
					Message: "repository postcondition S3 shared auth requires valid 64-character hex key_fingerprint and secret_fingerprint",
				}
			}
		}
	case domain.RepoTypePosix:
		if repo.PosixPath == "" || !filepath.IsAbs(repo.PosixPath) || filepath.Clean(repo.PosixPath) != repo.PosixPath || hasControlChars(repo.PosixPath) {
			return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("invalid POSIX repository path %q", repo.PosixPath)}
		}
	default:
		return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("unsupported repository type %q", repo.Type)}
	}

	// 3. SchedulePostcondition (Mandatory)
	sched := doc.SchedulePostcondition
	if !stanzaRegex.MatchString(sched.Stanza) {
		return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("invalid schedule postcondition stanza %q", sched.Stanza)}
	}
	if strings.TrimSpace(sched.FullOnCalendar) == "" || hasControlChars(sched.FullOnCalendar) || len(sched.FullOnCalendar) > 128 {
		return &ApplyError{Code: "plan_security_violation", Message: "invalid full_on_calendar expression"}
	}
	if strings.TrimSpace(sched.DiffOnCalendar) == "" || hasControlChars(sched.DiffOnCalendar) || len(sched.DiffOnCalendar) > 128 {
		return &ApplyError{Code: "plan_security_violation", Message: "invalid diff_on_calendar expression"}
	}

	// 4. Cross-Postcondition Coherence
	if doc.PostgresPostcondition.Stanza != doc.RepositoryPostcondition.Stanza {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("stanza mismatch: postgres postcondition stanza %q != repository postcondition stanza %q", doc.PostgresPostcondition.Stanza, doc.RepositoryPostcondition.Stanza),
		}
	}
	if doc.SchedulePostcondition.Stanza != doc.RepositoryPostcondition.Stanza {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("stanza mismatch: schedule postcondition stanza %q != repository postcondition stanza %q", doc.SchedulePostcondition.Stanza, doc.RepositoryPostcondition.Stanza),
		}
	}

	var hasSecretMaterialize bool
	var hasSecretRemove bool
	for _, op := range doc.Operations {
		if op.Kind == domain.OpSecretMaterialize {
			hasSecretMaterialize = true
		}
		if op.Kind == domain.OpSecretRemove {
			hasSecretRemove = true
		}
	}

	if repo.Type == domain.RepoTypePosix && hasSecretMaterialize {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: "secret materialize operation not permitted with POSIX repository",
		}
	}
	if repo.Type == domain.RepoTypeS3 {
		if repo.S3.Auth == domain.S3AuthAuto && hasSecretMaterialize {
			return &ApplyError{
				Code:    "plan_security_violation",
				Message: "secret materialize operation not permitted with S3 auto auth mode",
			}
		}
		if repo.S3.Auth == domain.S3AuthShared && hasSecretRemove {
			return &ApplyError{
				Code:    "plan_security_violation",
				Message: "secret remove operation not permitted with S3 shared auth mode",
			}
		}
	}

	// 5. Operations Validation
	seenIDs := make(map[string]struct{}, len(doc.Operations))
	for idx, op := range doc.Operations {
		if op.ID == "" {
			return &ApplyError{
				Code:    "plan_operation_invalid",
				Message: fmt.Sprintf("operation at index %d is missing ID", idx),
			}
		}
		if _, exists := seenIDs[op.ID]; exists {
			return &ApplyError{
				Code:    "plan_operation_invalid",
				Message: fmt.Sprintf("duplicate operation ID %q at index %d", op.ID, idx),
			}
		}
		seenIDs[op.ID] = struct{}{}

		switch op.Kind {
		case domain.OpPackageInstall:
			if op.Package == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: package details missing", op.ID)}
			}
			if op.Package.Name != "pgbackrest" {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: package %q is not permitted", op.ID, op.Package.Name)}
			}
			if op.Package.Manager != "apt" {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: package manager %q is not permitted", op.ID, op.Package.Manager)}
			}

		case domain.OpFileWrite:
			if op.File == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: file details missing", op.ID)}
			}
			cleanPath := filepath.Clean(op.File.Path)
			if cleanPath != domain.ManagedConfFilePath {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: writing to path %q is not permitted", op.ID, op.File.Path)}
			}
			if op.File.Owner != "root" || op.File.Group != "postgres" || op.File.Permissions != "0640" {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: invalid file metadata %s:%s %s", op.ID, op.File.Owner, op.File.Group, op.File.Permissions)}
			}
			// Strict: Content in JSON (if present) must match canonical bytes from repository postcondition
			canonicalConf := planner.GeneratePgBackRestConfFromPostcondition(doc.RepositoryPostcondition, doc.TargetCluster)
			if op.File.Content != "" && strings.TrimSpace(op.File.Content) != strings.TrimSpace(canonicalConf) {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: pgbackrest conf content does not match canonical postcondition", op.ID)}
			}
			if err := validateFileStateBefore(op.File.Before, op.ID); err != nil {
				return err
			}

		case domain.OpSecretMaterialize:
			if op.SecretMaterialize == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: secret materialize details missing", op.ID)}
			}
			cleanPath := filepath.Clean(op.SecretMaterialize.Path)
			if cleanPath != domain.ManagedSecretsFilePath {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: secret path %q is not permitted", op.ID, op.SecretMaterialize.Path)}
			}
			if op.SecretMaterialize.Owner != "root" || op.SecretMaterialize.Group != "postgres" || op.SecretMaterialize.Permissions != "0640" {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: invalid secret metadata %s:%s %s", op.ID, op.SecretMaterialize.Owner, op.SecretMaterialize.Group, op.SecretMaterialize.Permissions)}
			}
			if len(op.SecretMaterialize.Bindings) != 2 {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: expected exactly 2 secret bindings, got %d", op.ID, len(op.SecretMaterialize.Bindings))}
			}
			seenTargets := make(map[string]bool)
			for _, b := range op.SecretMaterialize.Bindings {
				if b.TargetKey != "repo1-s3-key" && b.TargetKey != "repo1-s3-key-secret" {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: unauthorized secret target key %q", op.ID, b.TargetKey)}
				}
				if seenTargets[b.TargetKey] {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: duplicate secret target key %q", op.ID, b.TargetKey)}
				}
				seenTargets[b.TargetKey] = true

				// Strict v0.1 invariant: fixed allowed environment variable mapping
				if b.TargetKey == "repo1-s3-key" && b.SourceEnv != "AWS_ACCESS_KEY_ID" {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: unauthorized source_env %q for repo1-s3-key (must be AWS_ACCESS_KEY_ID)", op.ID, b.SourceEnv)}
				}
				if b.TargetKey == "repo1-s3-key-secret" && b.SourceEnv != "AWS_SECRET_ACCESS_KEY" {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: unauthorized source_env %q for repo1-s3-key-secret (must be AWS_SECRET_ACCESS_KEY)", op.ID, b.SourceEnv)}
				}

				// Strict exact sha256 hex format validation
				if !sha256Regex.MatchString(b.SourceFingerprint) {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: source_fingerprint %q is not a valid 64-character hex SHA-256", op.ID, b.SourceFingerprint)}
				}
			}

			if doc.RepositoryPostcondition.Type == domain.RepoTypeS3 && doc.RepositoryPostcondition.S3 != nil && doc.RepositoryPostcondition.S3.Auth == domain.S3AuthShared {
				var keyFP, secFP string
				for _, b := range op.SecretMaterialize.Bindings {
					if b.TargetKey == "repo1-s3-key" {
						keyFP = b.SourceFingerprint
					}
					if b.TargetKey == "repo1-s3-key-secret" {
						secFP = b.SourceFingerprint
					}
				}
				if keyFP != doc.RepositoryPostcondition.S3.KeyFingerprint || secFP != doc.RepositoryPostcondition.S3.SecretFingerprint {
					return &ApplyError{
						Code:    "plan_security_violation",
						Message: fmt.Sprintf("op %s: secret materialize bindings fingerprints do not match repository postcondition fingerprints", op.ID),
					}
				}
			}

			if err := validateFileStateBefore(op.SecretMaterialize.Before, op.ID); err != nil {
				return err
			}

		case domain.OpSecretRemove:
			if op.SecretRemove == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: secret remove details missing", op.ID)}
			}
			cleanPath := filepath.Clean(op.SecretRemove.Path)
			if cleanPath != domain.ManagedSecretsFilePath {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: secret remove path %q is not permitted", op.ID, op.SecretRemove.Path)}
			}
			if err := validateFileStateBefore(op.SecretRemove.Before, op.ID); err != nil {
				return err
			}

		case domain.OpPgBackRestDefaultConfigRemove:
			if op.DefaultConfigRemove == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: default config remove details missing", op.ID)}
			}
			cleanPath := filepath.Clean(op.DefaultConfigRemove.Path)
			if cleanPath != domain.DefaultPgBackRestConfPath {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: default config remove path %q is not permitted", op.ID, op.DefaultConfigRemove.Path)}
			}
			if op.Action != domain.ActionRemove {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: default config remove action must be remove", op.ID)}
			}
			if op.Category != domain.CategoryFiles {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: default config remove category must be files", op.ID)}
			}

		case domain.OpPostgresConfigWrite:
			if op.PostgresConfig == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: postgres config details missing", op.ID)}
			}
			cleanPath := filepath.Clean(op.PostgresConfig.Path)
			if cleanPath != expectedPgConfPath {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: target config path %q does not match expected cluster path %q", op.ID, op.PostgresConfig.Path, expectedPgConfPath)}
			}
			if op.PostgresConfig.Owner != "root" || op.PostgresConfig.Group != "postgres" || op.PostgresConfig.Permissions != "0640" {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: invalid postgres config metadata %s:%s %s", op.ID, op.PostgresConfig.Owner, op.PostgresConfig.Group, op.PostgresConfig.Permissions)}
			}
			if len(op.PostgresConfig.Settings) != 3 {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: expected exactly 3 postgres settings, got %d", op.ID, len(op.PostgresConfig.Settings))}
			}
			seenSettings := make(map[string]bool)
			for _, s := range op.PostgresConfig.Settings {
				if !allowedPgSettings[s.Name] {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: postgres setting %q is not permitted", op.ID, s.Name)}
				}
				if seenSettings[s.Name] {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: duplicate postgres setting %q", op.ID, s.Name)}
				}
				seenSettings[s.Name] = true

				expVal := expectedPostValues[s.Name]
				if s.After != expVal {
					return &ApplyError{
						Code:    "plan_security_violation",
						Message: fmt.Sprintf("op %s: setting %q has value %q, expected %q (must match postcondition)", op.ID, s.Name, s.After, expVal),
					}
				}
			}

			// Reject any content tampering / extra injected directives
			canonicalConf := planner.GeneratePostgresConf(doc.PostgresPostcondition.Stanza)
			if op.PostgresConfig.Content != "" && op.PostgresConfig.Content != canonicalConf {
				return &ApplyError{
					Code:    "plan_security_violation",
					Message: fmt.Sprintf("op %s: config content does not match canonical pgsafe configuration", op.ID),
				}
			}
			if err := validateFileStateBefore(op.PostgresConfig.Before, op.ID); err != nil {
				return err
			}

		case domain.OpStanzaCreate:
			if op.Stanza == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: stanza details missing", op.ID)}
			}
			if !stanzaRegex.MatchString(op.Stanza.Stanza) || hasControlChars(op.Stanza.Stanza) {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: invalid stanza name %q", op.ID, op.Stanza.Stanza)}
			}
			if op.Stanza.Stanza != doc.RepositoryPostcondition.Stanza {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: stanza %q does not match repository postcondition stanza %q", op.ID, op.Stanza.Stanza, doc.RepositoryPostcondition.Stanza)}
			}
			if op.Stanza.TargetSystemIdentifier != doc.TargetCluster.SystemIdentifier {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: stanza system_identifier mismatch (%s != %s)", op.ID, op.Stanza.TargetSystemIdentifier, doc.TargetCluster.SystemIdentifier)}
			}

		case domain.OpSystemdUnitWrite:
			if op.Systemd == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: systemd details missing", op.ID)}
			}
			if !allowedUnits[op.Systemd.UnitName] {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: systemd unit %q is not permitted", op.ID, op.Systemd.UnitName)}
			}
			// Canonical unit content match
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
			}
			if op.Systemd.Content != "" && strings.TrimSpace(op.Systemd.Content) != strings.TrimSpace(canonicalUnit) {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: systemd unit content does not match canonical generator", op.ID)}
			}
			if err := validateFileStateBefore(op.Systemd.Before, op.ID); err != nil {
				return err
			}

		case domain.OpSystemdDaemonReload:
			// Barrier operation: allowed without custom payload

		case domain.OpSystemdUnitEnableStart:
			if op.Systemd == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: systemd details missing", op.ID)}
			}
			if op.Systemd.UnitName != "pgsafe-backup-full.timer" && op.Systemd.UnitName != "pgsafe-backup-diff.timer" {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: systemd unit %q cannot be enabled/started", op.ID, op.Systemd.UnitName)}
			}

		case domain.OpServiceRestart, domain.OpServiceReload:
			if op.Service == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: service details missing", op.ID)}
			}
			if op.Service.ServiceName != doc.TargetCluster.ServiceUnit {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: service name %q does not match cluster unit %q", op.ID, op.Service.ServiceName, doc.TargetCluster.ServiceUnit)}
			}

		default:
			return &ApplyError{
				Code:    "plan_operation_unsupported",
				Message: fmt.Sprintf("op %s: unsupported operation kind %q", op.ID, op.Kind),
			}
		}
	}

	// 5. Systemd Semantic Operation Closure
	var hasUnitWrite bool
	var daemonReloadCount int
	var lastUnitWriteIdx = -1
	var daemonReloadIdx = -1
	var firstEnableStartIdx = -1

	for i, op := range doc.Operations {
		if op.Kind == domain.OpSystemdUnitWrite {
			hasUnitWrite = true
			lastUnitWriteIdx = i
		}
		if op.Kind == domain.OpSystemdDaemonReload {
			daemonReloadCount++
			daemonReloadIdx = i
		}
		if op.Kind == domain.OpSystemdUnitEnableStart {
			if firstEnableStartIdx == -1 {
				firstEnableStartIdx = i
			}
		}
	}

	if daemonReloadCount > 1 {
		return &ApplyError{
			Code:    "plan_operation_invalid",
			Message: fmt.Sprintf("plan contains %d systemd.daemon_reload operations; maximum 1 permitted", daemonReloadCount),
		}
	}

	if hasUnitWrite {
		if daemonReloadCount != 1 {
			return &ApplyError{
				Code:    "plan_invalid",
				Message: "plan contains systemd.unit_write but lacks required systemd.daemon_reload barrier",
			}
		}
		if daemonReloadIdx < lastUnitWriteIdx {
			return &ApplyError{
				Code:    "plan_operation_invalid",
				Message: "systemd.daemon_reload must occur after all systemd.unit_write operations",
			}
		}
		if firstEnableStartIdx != -1 && daemonReloadIdx > firstEnableStartIdx {
			return &ApplyError{
				Code:    "plan_operation_invalid",
				Message: "systemd.daemon_reload must occur before systemd.unit_enable_start",
			}
		}
	} else if daemonReloadCount != 0 {
		return &ApplyError{
			Code:    "plan_operation_invalid",
			Message: "plan contains standalone systemd.daemon_reload without systemd.unit_write",
		}
	}

	return nil
}
