package domain

import "time"

type RecoveryStatus string

const (
	RecoverySafe     RecoveryStatus = "safe"
	RecoveryDegraded RecoveryStatus = "degraded"
	RecoveryUnsafe   RecoveryStatus = "unsafe"
)

type Report struct {
	SchemaVersion int            `json:"schema_version"`
	ToolVersion   string         `json:"tool_version"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Status        RecoveryStatus `json:"status"`
	Facts         Facts          `json:"facts"`
	Checks        []CheckResult  `json:"checks"`
}
