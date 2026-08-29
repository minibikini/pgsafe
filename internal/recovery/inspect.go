package recovery

import (
	"context"

	"github.com/minibikini/pgsafe/internal/domain"
)

type Inspector interface {
	Inspect(ctx context.Context) (domain.RecoveryFacts, error)
}

type DefaultInspector struct{}

func NewInspector() *DefaultInspector {
	return &DefaultInspector{}
}

func (d *DefaultInspector) Inspect(ctx context.Context) (domain.RecoveryFacts, error) {
	// v0.1 does not execute recovery drills, drill data is nil
	return domain.RecoveryFacts{
		LastDrill: nil,
	}, nil
}
