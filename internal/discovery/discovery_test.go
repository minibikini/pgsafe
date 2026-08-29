package discovery_test

import (
	"context"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
)

type mockPGInspector struct {
	pgFacts  domain.PostgresFacts
	walFacts domain.WALFacts
	err      error
}

func (m *mockPGInspector) Inspect(ctx context.Context) (domain.PostgresFacts, domain.WALFacts, error) {
	return m.pgFacts, m.walFacts, m.err
}

type mockPgBackRestInspector struct {
	facts domain.PgBackRestFacts
	err   error
}

func (m *mockPgBackRestInspector) Inspect(ctx context.Context, pg domain.PostgresFacts, wal domain.WALFacts) (domain.PgBackRestFacts, error) {
	return m.facts, m.err
}

type mockRecoveryInspector struct {
	facts domain.RecoveryFacts
	err   error
}

func (m *mockRecoveryInspector) Inspect(ctx context.Context) (domain.RecoveryFacts, error) {
	return m.facts, m.err
}

func TestDiscoverer(t *testing.T) {
	now := time.Now().UTC()
	d := &discovery.DefaultDiscoverer{
		PGInspector: &mockPGInspector{
			pgFacts: domain.PostgresFacts{
				Running:      true,
				Inspectable:  true,
				Version:      "18.2",
				MajorVersion: 18,
			},
			walFacts: domain.WALFacts{
				ArchiveMode: "on",
			},
		},
		PgBackRestInspector: &mockPgBackRestInspector{
			facts: domain.PgBackRestFacts{
				Installed:  true,
				Configured: true,
				Stanza:     "main",
			},
		},
		RecoveryInspector: &mockRecoveryInspector{
			facts: domain.RecoveryFacts{
				LastDrill: &domain.DrillFacts{
					Status:     "success",
					FinishedAt: now,
				},
			},
		},
	}

	facts, err := d.Discover(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !facts.Postgres.Running || facts.Postgres.MajorVersion != 18 {
		t.Errorf("unexpected pg facts: %+v", facts.Postgres)
	}
	if facts.PgBackRest.Stanza != "main" {
		t.Errorf("unexpected pgbackrest stanza: %s", facts.PgBackRest.Stanza)
	}
	if facts.Recovery.LastDrill == nil {
		t.Errorf("expected last drill not nil")
	}
}
