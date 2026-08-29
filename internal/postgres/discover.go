package postgres

import (
	"context"

	"github.com/minibikini/pgsafe/internal/domain"
)

type PostgresInspector interface {
	Inspect(ctx context.Context) (domain.PostgresFacts, domain.WALFacts, error)
}
