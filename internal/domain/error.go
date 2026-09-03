package domain

import "fmt"

const (
	ErrCodeClusterAmbiguous       = "postgres_cluster_ambiguous"
	ErrCodeDiscoveryFailed        = "discovery_failed"
	ErrCodeStanzaMismatch         = "pgbackrest_stanza_mismatch"
	ErrCodeTargetClusterMismatch  = "target_cluster_mismatch"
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
