package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
)

type ApplyStatus string

const (
	ApplyStatusConverged ApplyStatus = "converged"
	ApplyStatusPartial   ApplyStatus = "partial"
	ApplyStatusBlocked   ApplyStatus = "blocked"
	ApplyStatusFailed    ApplyStatus = "failed"
	ApplyStatusDryRun    ApplyStatus = "dry_run"
)

type OperationExecutionStatus string

const (
	OpStatusApplied          OperationExecutionStatus = "applied"
	OpStatusAlreadySatisfied OperationExecutionStatus = "already_satisfied"
	OpStatusFailed           OperationExecutionStatus = "failed"
	OpStatusNotRun           OperationExecutionStatus = "not_run"
)

type ApplyError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

func (e *ApplyError) Error() string {
	if e.Detail != "" {
		return e.Message + ": " + e.Detail
	}
	return e.Message
}

type OperationResult struct {
	ID     string                   `json:"id"`
	Kind   domain.OperationKind     `json:"kind"`
	Status OperationExecutionStatus `json:"status"`
	Error  *ApplyError              `json:"error,omitempty"`
}

const (
	ApplyReportSchemaVersion = 1
)

type ApplyReport struct {
	SchemaVersion       int                      `json:"schema_version"`
	PlanID              string                   `json:"plan_id"`
	AppliedAt           time.Time                `json:"applied_at"`
	Status              ApplyStatus              `json:"status"`
	MutationStarted     bool                     `json:"mutation_started"`
	TargetCluster       domain.ClusterIdentifier `json:"target_cluster"`
	Operations          []OperationResult        `json:"operations"`
	ConfigurationStatus string                   `json:"configuration_status"` // "converged" or "diverged"
	RecoveryStatus      domain.RecoveryStatus    `json:"recovery_status"`      // "unsafe", "degraded", "safe"
	Error               *ApplyError              `json:"error,omitempty"`
}

func NewApplyReport(planID string, target domain.ClusterIdentifier) ApplyReport {
	return ApplyReport{
		SchemaVersion:       ApplyReportSchemaVersion,
		PlanID:              planID,
		AppliedAt:           time.Now().UTC(),
		Status:              ApplyStatusConverged,
		MutationStarted:     false,
		TargetCluster:       target,
		ConfigurationStatus: "diverged",
		RecoveryStatus:      domain.RecoveryUnsafe,
	}
}

func CalculatePlanID(doc domain.PlanDocument) string {
	// Canonical plan ID is SHA-256 of deterministic fields
	type CanonicalPlan struct {
		SchemaVersion           int                            `json:"schema_version"`
		TargetCluster           domain.ClusterIdentifier       `json:"target_cluster"`
		RequiresRestart         bool                           `json:"requires_restart"`
		RequiresReload          bool                           `json:"requires_reload"`
		PostgresPostcondition   *domain.PostgresPostcondition   `json:"postgres_postcondition,omitempty"`
		RepositoryPostcondition *domain.RepositoryPostcondition `json:"repository_postcondition,omitempty"`
		SchedulePostcondition   *domain.SchedulePostcondition   `json:"schedule_postcondition,omitempty"`
		Operations              []domain.Operation             `json:"operations"`
	}

	cp := CanonicalPlan{
		SchemaVersion:           doc.SchemaVersion,
		TargetCluster:           doc.TargetCluster,
		RequiresRestart:         doc.RequiresRestart,
		RequiresReload:          doc.RequiresReload,
		PostgresPostcondition:   doc.PostgresPostcondition,
		RepositoryPostcondition: doc.RepositoryPostcondition,
		SchedulePostcondition:   doc.SchedulePostcondition,
		Operations:              doc.Operations,
	}

	data, err := json.Marshal(cp)
	if err != nil {
		return ""
	}

	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
