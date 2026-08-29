package pgbackrest

import (
	"context"

	"github.com/minibikini/pgsafe/internal/domain"
)

type PgBackRestInspector interface {
	Inspect(ctx context.Context, pg domain.PostgresFacts, wal domain.WALFacts) (domain.PgBackRestFacts, error)
}
