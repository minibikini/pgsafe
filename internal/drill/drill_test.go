package drill_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/drill"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type fakeRunner struct {
	runFn func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	return "/usr/bin/" + file, nil
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	if f.runFn != nil {
		return f.runFn(ctx, name, args...)
	}
	return exec.CommandResult{ExitCode: 0}, nil
}

type fakeDiscoverer struct {
	factsList []domain.Facts
	idx       int
}

func (f *fakeDiscoverer) Discover(ctx context.Context) (domain.Facts, error) {
	if len(f.factsList) == 0 {
		return domain.Facts{}, nil
	}
	if f.idx >= len(f.factsList) {
		return f.factsList[len(f.factsList)-1], nil
	}
	res := f.factsList[f.idx]
	f.idx++
	return res, nil
}

func (f *fakeDiscoverer) DiscoverPlanningState(ctx context.Context, managedConfPath string, repoCfg domain.RepositoryConfig) (domain.PlanningState, error) {
	facts, err := f.Discover(ctx)
	return domain.PlanningState{Recovery: facts}, err
}

type mockRow struct {
	val any
	err error
}

func (r mockRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) == 0 {
		return nil
	}

	switch d := dest[0].(type) {
	case *string:
		if s, ok := r.val.(string); ok {
			*d = s
			return nil
		}
	case *int:
		if i, ok := r.val.(int); ok {
			*d = i
			return nil
		}
	case *bool:
		if b, ok := r.val.(bool); ok {
			*d = b
			return nil
		}
	}
	return nil
}

type mockConn struct {
	responses map[string]mockRow
}

func (m *mockConn) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if r, ok := m.responses[sql]; ok {
		return r
	}
	return mockRow{err: pgx.ErrNoRows}
}

func (m *mockConn) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return nil, pgx.ErrNoRows
}

func (m *mockConn) Close(ctx context.Context) error {
	return nil
}

func TestManager_PostgresDown_BlocksDrill(t *testing.T) {
	disc := &fakeDiscoverer{
		factsList: []domain.Facts{
			{
				Postgres: domain.PostgresFacts{Running: false},
			},
		},
	}

	mgr := &drill.Manager{
		Runner:      &fakeRunner{},
		Discoverer:  disc,
		ToolVersion: "0.1.0",
	}

	report, err := mgr.RunDrill(context.Background(), drill.DrillOptions{})
	if err == nil {
		t.Fatalf("expected error when postgres is down")
	}

	if report.Status != "failed" {
		t.Errorf("expected report status failed, got: %s", report.Status)
	}
	if report.Error == nil || report.Error.Code != domain.ErrCodeDiscoveryFailed {
		t.Errorf("expected ErrCodeDiscoveryFailed, got: %+v", report.Error)
	}
}

func TestManager_NoBackups_BlocksDrill(t *testing.T) {
	disc := &fakeDiscoverer{
		factsList: []domain.Facts{
			{
				Postgres: domain.PostgresFacts{
					Running:          true,
					Inspectable:      true,
					SystemIdentifier: "12345",
				},
				PgBackRest: domain.PgBackRestFacts{
					Installed:        true,
					Configured:       true,
					Stanza:           "main",
					SystemIdentifier: "12345",
					MatchStatus:      domain.StanzaMatchMatched,
					Backups:          []domain.BackupFacts{}, // No backups!
				},
			},
		},
	}

	mgr := &drill.Manager{
		Runner:      &fakeRunner{},
		Discoverer:  disc,
		ToolVersion: "0.1.0",
	}

	report, err := mgr.RunDrill(context.Background(), drill.DrillOptions{})
	if err == nil {
		t.Fatalf("expected error when no backups found")
	}

	if report.Error == nil || report.Error.Code != "no_backups_found" {
		t.Errorf("expected no_backups_found error, got: %+v", report.Error)
	}
}

func TestManager_SuccessfulDrill(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "drill.json")

	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	repoOK := true
	lastArchived := time.Now().Add(-5 * time.Minute)

	preFacts := domain.Facts{
		Postgres: domain.PostgresFacts{
			Running:          true,
			Inspectable:      true,
			MajorVersion:     16,
			ClusterName:      "main",
			SystemIdentifier: "1234567890",
		},
		WAL: domain.WALFacts{
			Level:          "replica",
			ArchiveMode:    "on",
			ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
			LastArchivedAt: &lastArchived,
		},
		PgBackRest: domain.PgBackRestFacts{
			Installed:        true,
			Configured:       true,
			Stanza:           "main",
			SystemIdentifier: "1234567890",
			MatchStatus:      domain.StanzaMatchMatched,
			RepositoryOK:     &repoOK,
			Backups: []domain.BackupFacts{
				{
					Label:     "20260902-224500F",
					Type:      "full",
					StartedAt: time.Now().Add(-10 * time.Minute),
					StoppedAt: time.Now().Add(-9 * time.Minute),
				},
			},
		},
	}

	postFacts := preFacts
	postFacts.Recovery.LastDrill = &domain.DrillFacts{
		Status:     "success",
		FinishedAt: time.Now(),
		RTOSeconds: 2,
	}

	disc := &fakeDiscoverer{
		factsList: []domain.Facts{preFacts, postFacts},
	}

	mockC := &mockConn{
		responses: map[string]mockRow{
			"SELECT pg_is_in_recovery();": {val: false},
			postgres.QuerySystemIdentifier: {val: "1234567890"},
			"SELECT count(*) FROM pg_database;": {val: 3},
		},
	}

	mgr := &drill.Manager{
		Runner:     runner,
		Discoverer: disc,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
		ToolVersion: "0.1.0",
		StatePath:   statePath,
	}

	report, err := mgr.RunDrill(context.Background(), drill.DrillOptions{
		StatePath: statePath,
	})
	if err != nil {
		t.Fatalf("unexpected error during drill: %v", err)
	}

	if report.Status != "success" {
		t.Errorf("expected report status success, got: %s", report.Status)
	}
	if report.VerifiedSystemIdentifier != "1234567890" {
		t.Errorf("expected VerifiedSystemIdentifier=1234567890, got: %s", report.VerifiedSystemIdentifier)
	}
	if report.DatabaseCount != 3 {
		t.Errorf("expected DatabaseCount=3, got: %d", report.DatabaseCount)
	}
	if report.RTOSeconds < 1 {
		t.Errorf("expected RTOSeconds >= 1, got: %d", report.RTOSeconds)
	}
	if report.RecoveryStatus != domain.RecoverySafe {
		t.Errorf("expected RecoveryStatus=safe after successful drill, got: %s", report.RecoveryStatus)
	}
}
