package discovery

import (
	"context"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/host"
	"github.com/minibikini/pgsafe/internal/pgbackrest"
	"github.com/minibikini/pgsafe/internal/postgres"
	"github.com/minibikini/pgsafe/internal/recovery"
)

type Discoverer interface {
	Discover(ctx context.Context) (domain.Facts, error)
	DiscoverPlanningState(ctx context.Context, managedConfPath string, repoCfg domain.RepositoryConfig) (domain.PlanningState, error)
}

type DefaultDiscoverer struct {
	PGInspector         postgres.PostgresInspector
	PgBackRestInspector pgbackrest.PgBackRestInspector
	RecoveryInspector   recovery.Inspector
	HostInspector       *host.Inspector
}

func NewDiscoverer(runner exec.CommandRunner) *DefaultDiscoverer {
	return &DefaultDiscoverer{
		PGInspector:         postgres.NewInspector(runner),
		PgBackRestInspector: pgbackrest.NewInspector(runner),
		RecoveryInspector:   recovery.NewInspector(),
		HostInspector:       host.NewInspector(runner),
	}
}

func (d *DefaultDiscoverer) Discover(ctx context.Context) (domain.Facts, error) {
	pgFacts, walFacts, err := d.PGInspector.Inspect(ctx)
	if err != nil {
		return domain.Facts{}, err
	}

	pgbrFacts, err := d.PgBackRestInspector.Inspect(ctx, pgFacts, walFacts)
	if err != nil {
		return domain.Facts{}, err
	}

	recFacts, err := d.RecoveryInspector.Inspect(ctx)
	if err != nil {
		return domain.Facts{}, err
	}

	return domain.Facts{
		Postgres:   pgFacts,
		WAL:        walFacts,
		PgBackRest: pgbrFacts,
		Recovery:   recFacts,
	}, nil
}

func (d *DefaultDiscoverer) DiscoverPlanningState(ctx context.Context, managedConfPath string, repoCfg domain.RepositoryConfig) (domain.PlanningState, error) {
	facts, err := d.Discover(ctx)
	if err != nil {
		return domain.PlanningState{}, err
	}

	hostFacts, err := d.HostInspector.Inspect(ctx, managedConfPath, repoCfg, facts.Postgres)
	if err != nil {
		return domain.PlanningState{}, err
	}

	return domain.PlanningState{
		Recovery: facts,
		Host:     hostFacts,
	}, nil
}
