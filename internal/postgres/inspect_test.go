package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/postgres"
)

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
	case **time.Time:
		if t, ok := r.val.(*time.Time); ok {
			*d = t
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

func (m *mockConn) Close(ctx context.Context) error {
	return nil
}

func TestParseVersion(t *testing.T) {
	tests := []struct {
		input       string
		expectedVer string
		expectedMaj int
	}{
		{"18.2 (Debian 18.2-1.pgdg120+1)", "18.2", 18},
		{"16.4", "16.4", 16},
		{"15.1.2", "15.1.2", 15},
		{"", "", 0},
		{"invalid", "invalid", 0},
	}

	for _, tt := range tests {
		ver, maj := postgres.ParseVersion(tt.input)
		if ver != tt.expectedVer || maj != tt.expectedMaj {
			t.Errorf("ParseVersion(%q) = (%q, %d); expected (%q, %d)", tt.input, ver, maj, tt.expectedVer, tt.expectedMaj)
		}
	}
}

type fakeRunner struct {
	runFn func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	if f.runFn != nil {
		return f.runFn(ctx, name, args...)
	}
	return exec.CommandResult{}, errors.New("command not found")
}

func TestInspector_Inspect_Success(t *testing.T) {
	archivedTime := time.Date(2026, 8, 30, 3, 45, 0, 0, time.UTC)
	mock := &mockConn{
		responses: map[string]mockRow{
			postgres.QueryServerVersion:  {val: "18.2 (Debian 18.2-1)"},
			postgres.QueryDataDirectory:  {val: "/var/lib/postgresql/18/main"},
			postgres.QueryPort:           {val: "5432"},
			postgres.QueryCurrentUser:    {val: "postgres"},
			postgres.QueryWALLevel:       {val: "replica"},
			postgres.QueryArchiveMode:    {val: "on"},
			postgres.QueryArchiveCommand: {val: "pgbackrest --stanza=main archive-push %p"},
			postgres.QueryLastArchived:   {val: &archivedTime},
		},
	}

	inspector := &postgres.Inspector{
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mock, nil
		},
	}

	pgFacts, walFacts, err := inspector.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !pgFacts.Running || !pgFacts.Inspectable {
		t.Errorf("expected running and inspectable true, got running=%v inspectable=%v", pgFacts.Running, pgFacts.Inspectable)
	}
	if pgFacts.MajorVersion != 18 || pgFacts.Version != "18.2" {
		t.Errorf("expected version 18.2 / major 18, got version %s major %d", pgFacts.Version, pgFacts.MajorVersion)
	}
	if pgFacts.DataDirectory != "/var/lib/postgresql/18/main" {
		t.Errorf("expected data_dir /var/lib/postgresql/18/main, got %s", pgFacts.DataDirectory)
	}
	if walFacts.Level != "replica" {
		t.Errorf("expected wal_level replica, got %s", walFacts.Level)
	}
	if walFacts.ArchiveMode != "on" {
		t.Errorf("expected archive_mode on, got %s", walFacts.ArchiveMode)
	}
	if walFacts.ArchiveCommand != "pgbackrest --stanza=main archive-push %p" {
		t.Errorf("expected archive_command configured, got %s", walFacts.ArchiveCommand)
	}
	if walFacts.LastArchivedAt == nil || !walFacts.LastArchivedAt.Equal(archivedTime) {
		t.Errorf("expected last archived %v, got %v", archivedTime, walFacts.LastArchivedAt)
	}
}

func TestInspector_Inspect_UninspectableRunning(t *testing.T) {
	fake := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if name == "pg_isready" {
				return exec.CommandResult{ExitCode: 0}, nil
			}
			return exec.CommandResult{ExitCode: 1}, nil
		},
	}

	inspector := &postgres.Inspector{
		Runner: fake,
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return nil, &pgconn.PgError{Message: "auth failed"}
		},
	}

	pgFacts, _, err := inspector.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !pgFacts.Running {
		t.Errorf("expected running=true")
	}
	if pgFacts.Inspectable {
		t.Errorf("expected inspectable=false")
	}
}
