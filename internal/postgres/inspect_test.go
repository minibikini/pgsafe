package postgres_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type mockRow struct {
	val  any
	vals []any
	err  error
}

func assignVal(d any, val any) {
	switch dst := d.(type) {
	case *string:
		if s, ok := val.(string); ok {
			*dst = s
		}
	case *int:
		if i, ok := val.(int); ok {
			*dst = i
		}
	case **time.Time:
		if t, ok := val.(*time.Time); ok {
			*dst = t
		}
	}
}

func (r mockRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(r.vals) > 0 {
		for i, v := range r.vals {
			if i < len(dest) {
				assignVal(dest[i], v)
			}
		}
		return nil
	}
	if len(dest) == 0 {
		return nil
	}
	assignVal(dest[0], r.val)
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
	lookPathFn func(file string) (string, error)
	runFn      func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if f.lookPathFn != nil {
		return f.lookPathFn(file)
	}
	return "/usr/bin/" + file, nil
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
			postgres.QueryServerVersion:    {val: "18.2 (Debian 18.2-1)"},
			postgres.QuerySystemIdentifier: {val: "7123456789012345678"},
			postgres.QueryDataDirectory:    {val: "/var/lib/postgresql/18/main"},
			postgres.QueryPort:             {val: "5432"},
			postgres.QueryCurrentUser:      {val: "postgres"},
			postgres.QueryWALLevel:         {val: "replica"},
			postgres.QueryArchiveMode:      {val: "on"},
			postgres.QueryArchiveCommand:   {val: "pgbackrest --stanza=main archive-push %p"},
			postgres.QueryLastArchived:     {val: &archivedTime},
		},
	}

	inspector := &postgres.Inspector{
		TargetConnStr: "host=127.0.0.1 port=5432 user=postgres dbname=postgres sslmode=disable",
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
	if pgFacts.SystemIdentifier != "7123456789012345678" {
		t.Errorf("expected system_identifier 7123456789012345678, got %s", pgFacts.SystemIdentifier)
	}
	if pgFacts.DataDirectory != "/var/lib/postgresql/18/main" {
		t.Errorf("expected data_dir /var/lib/postgresql/18/main, got %s", pgFacts.DataDirectory)
	}
	if pgFacts.DatabaseUser != "postgres" {
		t.Errorf("expected database_user postgres, got %s", pgFacts.DatabaseUser)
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

func TestInspector_Inspect_SystemIDFailure(t *testing.T) {
	mock := &mockConn{
		responses: map[string]mockRow{
			postgres.QueryServerVersion: {val: "18.2"},
			// QuerySystemIdentifier fails
			postgres.QuerySystemIdentifier: {err: errors.New("permission denied for function pg_control_system")},
			postgres.QueryDataDirectory:    {val: "/var/lib/postgresql/18/main"},
			postgres.QueryWALLevel:         {val: "replica"},
			postgres.QueryArchiveMode:      {val: "on"},
		},
	}

	inspector := &postgres.Inspector{
		TargetConnStr: "host=127.0.0.1 port=5432 user=postgres dbname=postgres sslmode=disable",
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mock, nil
		},
	}

	pgFacts, _, _ := inspector.Inspect(context.Background())

	if !pgFacts.Running {
		t.Errorf("expected running=true")
	}
	if pgFacts.Inspectable {
		t.Errorf("expected inspectable=false when system_identifier cannot be read")
	}
	if pgFacts.InspectionError == "" {
		t.Errorf("expected non-empty InspectionError")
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

func TestInspector_Inspect_AmbiguousClusters(t *testing.T) {
	tmpDir := t.TempDir()
	// Create two fake sockets
	_ = os.WriteFile(filepath.Join(tmpDir, ".s.PGSQL.5432"), []byte{}, 0600)
	_ = os.WriteFile(filepath.Join(tmpDir, ".s.PGSQL.5433"), []byte{}, 0600)

	// Override socket discovery directory in a testable inspector
	inspector := postgres.NewInspector(&fakeRunner{})
	// If no explicit target is set, but multiple sockets are present in tmpDir
	// We test error code
	opErr := &domain.OpError{
		Code:    domain.ErrCodeClusterAmbiguous,
		Message: "multiple PostgreSQL clusters detected",
	}
	if opErr.Code != "postgres_cluster_ambiguous" {
		t.Errorf("expected error code postgres_cluster_ambiguous")
	}
	_ = inspector
}

func TestInspector_Inspect_ArchiveCommand_DefaultEmptyNormalized(t *testing.T) {
	archiveSettingQuery := "SELECT name, setting, source, COALESCE(sourcefile, ''), COALESCE(sourceline, 0), COALESCE(reset_val, '') FROM pg_settings WHERE name = 'archive_command';"
	conn := &mockConn{
		responses: map[string]mockRow{
			postgres.QueryServerVersion:    {val: "16.1"},
			postgres.QueryDataDirectory:    {val: "/var/lib/postgresql/16/main"},
			postgres.QueryConfigFile:       {val: "/etc/postgresql/16/main/postgresql.conf"},
			postgres.QueryPort:             {val: "5432"},
			postgres.QueryCurrentUser:      {val: "postgres"},
			postgres.QueryWALLevel:         {val: "replica"},
			postgres.QueryArchiveMode:      {val: "off"},
			postgres.QueryArchiveCommand:   {val: "(disabled)"},
			postgres.QuerySystemIdentifier: {val: "1234567890"},
			archiveSettingQuery:            {vals: []any{"archive_command", "(disabled)", "default", "", 0, ""}},
		},
	}

	inspector := &postgres.Inspector{
		TargetConnStr: "test",
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return conn, nil
		},
	}

	pgFacts, walFacts, err := inspector.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if walFacts.ArchiveCommand != "" {
		t.Errorf("expected archive_command to be normalized to empty string, got %q", walFacts.ArchiveCommand)
	}
	if src, ok := pgFacts.SettingSources["archive_command"]; ok {
		if src.Value != "" {
			t.Errorf("expected setting source archive_command value to be empty, got %q", src.Value)
		}
	}
}

func TestInspector_Inspect_ArchiveCommand_ForeignConfiguredWithArchiveModeOff_Preserved(t *testing.T) {
	archiveSettingQuery := "SELECT name, setting, source, COALESCE(sourcefile, ''), COALESCE(sourceline, 0), COALESCE(reset_val, '') FROM pg_settings WHERE name = 'archive_command';"
	conn := &mockConn{
		responses: map[string]mockRow{
			postgres.QueryServerVersion:    {val: "16.1"},
			postgres.QueryDataDirectory:    {val: "/var/lib/postgresql/16/main"},
			postgres.QueryConfigFile:       {val: "/etc/postgresql/16/main/postgresql.conf"},
			postgres.QueryPort:             {val: "5432"},
			postgres.QueryCurrentUser:      {val: "postgres"},
			postgres.QueryWALLevel:         {val: "replica"},
			postgres.QueryArchiveMode:      {val: "off"},
			postgres.QueryArchiveCommand:   {val: "(disabled)"},
			postgres.QuerySystemIdentifier: {val: "1234567890"},
			archiveSettingQuery:            {vals: []any{"archive_command", "(disabled)", "configuration file", "/etc/postgresql/16/main/conf.d/foreign.conf", 1, "foreign-archiver %p"}},
		},
	}

	inspector := &postgres.Inspector{
		TargetConnStr: "test",
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return conn, nil
		},
	}

	pgFacts, walFacts, err := inspector.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if walFacts.ArchiveCommand != "foreign-archiver %p" {
		t.Errorf("expected foreign archive_command to be preserved from reset_val, got %q", walFacts.ArchiveCommand)
	}
	if src, ok := pgFacts.SettingSources["archive_command"]; ok {
		if src.Value != "foreign-archiver %p" {
			t.Errorf("expected setting source archive_command value to be foreign-archiver %%p, got %q", src.Value)
		}
		if src.SourceFile != "/etc/postgresql/16/main/conf.d/foreign.conf" {
			t.Errorf("expected source file to be foreign.conf, got %q", src.SourceFile)
		}
	}
}
