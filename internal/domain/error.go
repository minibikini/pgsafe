package domain

import "fmt"

const (
	ErrCodeClusterAmbiguous       = "postgres_cluster_ambiguous"
	ErrCodeDiscoveryFailed        = "discovery_failed"
	ErrCodeStanzaMismatch         = "pgbackrest_stanza_mismatch"
	ErrCodeTargetClusterMismatch  = "target_cluster_mismatch"
	ErrCodeBackupExecutionFailed  = "backup_execution_failed"
	ErrCodeBackupPostDiscovery    = "backup_post_discovery_failed"
	ErrCodeBackupNotCreated       = "backup_not_created"
	ErrCodeBackupAmbiguousCreation = "backup_ambiguous_creation"
	ErrCodeBackupIdentityMismatch = "backup_identity_mismatch"
	ErrCodeBackupTypeInvalid      = "backup_type_invalid"
	ErrCodeBackupBaseRequired     = "backup_base_required"
	ErrCodeDrillStartupFailed     = "drill_startup_failed"
	ErrCodeDrillConnectionFailed  = "drill_connection_failed"
	ErrCodeDrillVerifyFailed      = "drill_verification_failed"
	ErrCodeDrillIdentityMismatch  = "drill_identity_mismatch"
	ErrCodeDrillPersistFailed     = "drill_state_persist_failed"
	ErrCodeDrillPostDiscovery     = "drill_post_discovery_failed"
	ErrCodeDrillStopFailed        = "drill_stop_failed"
	ErrCodeDrillTablespacesUnsupported = "drill_tablespaces_unsupported"
)

type OpError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
	Err     error  `json:"-"`
}

func (e *OpError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s (%s)", e.Code, e.Message, e.Detail)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *OpError) Unwrap() error {
	return e.Err
}

type ErrorEnvelope struct {
	SchemaVersion int         `json:"schema_version"`
	Error         ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}
