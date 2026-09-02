package executor

import (
	"fmt"
	"path/filepath"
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

func ValidatePlanDocument(doc domain.PlanDocument) error {
	if doc.SchemaVersion != 1 {
		return &ApplyError{
			Code:    "plan_schema_invalid",
			Message: fmt.Sprintf("unsupported plan schema_version %d (supported: 1)", doc.SchemaVersion),
		}
	}

	if doc.TargetCluster.SystemIdentifier == "" {
		return &ApplyError{
			Code:    "plan_target_invalid",
			Message: "plan target_cluster system_identifier is required",
		}
	}
	if doc.TargetCluster.MajorVersion < 15 || doc.TargetCluster.MajorVersion > 18 {
		return &ApplyError{
			Code:    "plan_target_invalid",
			Message: fmt.Sprintf("plan target_cluster major version %d is not supported", doc.TargetCluster.MajorVersion),
		}
	}
	if doc.TargetCluster.ClusterName == "" || doc.TargetCluster.ServiceUnit == "" {
		return &ApplyError{
			Code:    "plan_target_invalid",
			Message: "plan target_cluster must have cluster_name and service_unit",
		}
	}
	if doc.TargetCluster.ClusterUser != "" && doc.TargetCluster.ClusterUser != "postgres" {
		return &ApplyError{
			Code:    "plan_target_invalid",
			Message: fmt.Sprintf("target_cluster cluster_user %q is not supported (must be 'postgres')", doc.TargetCluster.ClusterUser),
		}
	}

	expectedPgConfPath := fmt.Sprintf("/etc/postgresql/%d/%s/conf.d/99-pgsafe.conf", doc.TargetCluster.MajorVersion, doc.TargetCluster.ClusterName)

	// Invariant: PostgresPostcondition is MANDATORY
	if doc.PostgresPostcondition == nil {
		return &ApplyError{
			Code:    "plan_invalid",
			Message: "plan document is missing required postgres_postcondition",
		}
	}

	cleanPostPath := filepath.Clean(doc.PostgresPostcondition.ConfigPath)
	if cleanPostPath != expectedPgConfPath {
		return &ApplyError{
			Code:    "plan_security_violation",
			Message: fmt.Sprintf("postcondition config path %q does not match expected %q", doc.PostgresPostcondition.ConfigPath, expectedPgConfPath),
		}
	}
	if strings.TrimSpace(doc.PostgresPostcondition.Stanza) == "" {
		return &ApplyError{
			Code:    "plan_invalid",
			Message: "postcondition stanza is required",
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

	for idx, op := range doc.Operations {
		if op.ID == "" {
			return &ApplyError{
				Code:    "plan_operation_invalid",
				Message: fmt.Sprintf("operation at index %d is missing ID", idx),
			}
		}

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
				if strings.TrimSpace(b.SourceEnv) == "" {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: empty source_env for target %s", op.ID, b.TargetKey)}
				}
				if strings.TrimSpace(b.SourceFingerprint) == "" {
					return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: empty source_fingerprint for target %s", op.ID, b.TargetKey)}
				}
			}

		case domain.OpSecretRemove:
			if op.SecretRemove == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: secret remove details missing", op.ID)}
			}
			cleanPath := filepath.Clean(op.SecretRemove.Path)
			if cleanPath != domain.ManagedSecretsFilePath {
				return &ApplyError{Code: "plan_security_violation", Message: fmt.Sprintf("op %s: secret remove path %q is not permitted", op.ID, op.SecretRemove.Path)}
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

		case domain.OpStanzaCreate:
			if op.Stanza == nil {
				return &ApplyError{Code: "plan_operation_invalid", Message: fmt.Sprintf("op %s: stanza details missing", op.ID)}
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

	return nil
}
