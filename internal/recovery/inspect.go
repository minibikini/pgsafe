package recovery

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
)

const DefaultDrillStatePath = "/var/lib/pgsafe/drill.json"

type StoredDrillState struct {
	Status           string    `json:"status"`
	FinishedAt       time.Time `json:"finished_at"`
	RTOSeconds       int64     `json:"rto_seconds"`
	SystemIdentifier string    `json:"system_identifier,omitempty"`
	BackupLabel      string    `json:"backup_label,omitempty"`
	ToolVersion      string    `json:"tool_version,omitempty"`
}

type Inspector interface {
	Inspect(ctx context.Context) (domain.RecoveryFacts, error)
}

type DefaultInspector struct {
	StatePath string
}

func NewInspector() *DefaultInspector {
	return &DefaultInspector{
		StatePath: DefaultDrillStatePath,
	}
}

func (d *DefaultInspector) Inspect(ctx context.Context) (domain.RecoveryFacts, error) {
	statePath := d.StatePath
	if statePath == "" {
		statePath = DefaultDrillStatePath
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return domain.RecoveryFacts{LastDrill: nil}, nil
		}
		return domain.RecoveryFacts{
			InspectionError: err.Error(),
		}, nil
	}

	var state StoredDrillState
	if err := json.Unmarshal(data, &state); err != nil {
		return domain.RecoveryFacts{
			InspectionError: err.Error(),
		}, nil
	}

	return domain.RecoveryFacts{
		LastDrill: &domain.DrillFacts{
			Status:     state.Status,
			FinishedAt: state.FinishedAt,
			RTOSeconds: state.RTOSeconds,
		},
	}, nil
}
