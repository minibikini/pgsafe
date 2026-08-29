package discovery

import (
	"context"

	"github.com/minibikini/pgsafe/internal/domain"
)

type Discoverer interface {
	Discover(ctx context.Context) (domain.Facts, error)
}
