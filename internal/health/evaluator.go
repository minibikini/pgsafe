package health

import (
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
)

type Evaluator interface {
	Evaluate(facts domain.Facts) domain.Report
}

type DefaultEvaluator struct{}

func (DefaultEvaluator) Evaluate(facts domain.Facts) domain.Report {
	status := domain.RecoveryUnsafe

	return domain.Report{
		SchemaVersion: 1,
		ToolVersion:   "dev",
		GeneratedAt:   time.Now().UTC(),
		Status:        status,
		Facts:         facts,
		Checks:        []domain.CheckResult{},
	}
}
