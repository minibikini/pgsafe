package executor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type internalMockConn struct {
	entries []postgres.FileSettingEntry
}

func (m *internalMockConn) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return nil
}

func (m *internalMockConn) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return &internalMockRows{entries: m.entries}, nil
}

func (m *internalMockConn) Close(ctx context.Context) error {
	return nil
}

type internalMockRows struct {
	entries []postgres.FileSettingEntry
	idx     int
}

func (m *internalMockRows) Close()                                         {}
func (m *internalMockRows) Err() error                                    { return nil }
func (m *internalMockRows) CommandTag() pgconn.CommandTag                 { return pgconn.CommandTag{} }
func (m *internalMockRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (m *internalMockRows) Values() ([]any, error)                        { return nil, nil }
func (m *internalMockRows) RawValues() [][]byte                           { return nil }
func (m *internalMockRows) Conn() *pgx.Conn                               { return nil }

func (m *internalMockRows) Next() bool {
	if m.idx < len(m.entries) {
		m.idx++
		return true
	}
	return false
}

func (m *internalMockRows) Scan(dest ...any) error {
	e := m.entries[m.idx-1]
	if len(dest) >= 5 {
		if name, ok := dest[0].(*string); ok {
			*name = e.Name
		}
		if sf, ok := dest[1].(*string); ok {
			*sf = e.SourceFile
		}
		if errStr, ok := dest[2].(*string); ok {
			*errStr = e.Error
		}
		if seqno, ok := dest[3].(*int); ok {
			*seqno = e.SeqNo
		}
		if applied, ok := dest[4].(*bool); ok {
			*applied = e.Applied
		}
	}
	return nil
}

func TestExecuteOperation_PostgresConfigWrite_SyntaxError_RollsBack(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "99-pgsafe.conf")

	// 1. Existing initial content
	initialContent := "# initial safe config\nwal_level = 'replica'\n"
	if err := os.WriteFile(confPath, []byte(initialContent), 0640); err != nil {
		t.Fatalf("failed setup: %v", err)
	}

	mockC := &internalMockConn{
		entries: []postgres.FileSettingEntry{
			{
				Name:       "",
				SourceFile: confPath,
				Error:      "syntax error at or near 'BROKEN'",
				SeqNo:      10,
				Applied:    false,
			},
		},
	}

	target := domain.ClusterIdentifier{
		MajorVersion:     16,
		ClusterName:      "main",
		ServiceUnit:      "postgresql@16-main.service",
		SystemIdentifier: "1234567890",
		SocketDirectory:  tempDir,
		Port:             5432,
		ClusterUser:      "postgres",
	}

	execEngine := &Executor{
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}

	op := domain.Operation{
		ID:       "write_postgres_conf",
		Kind:     domain.OpPostgresConfigWrite,
		Category: domain.CategoryPostgres,
		Action:   domain.ActionModify,
		PostgresConfig: &domain.PostgresConfigOperation{
			Path:         confPath,
			Content:      "wal_level = 'replica'\nBROKEN SYNTAX\narchive_mode = 'on'\narchive_command = 'test'\n",
			Owner:        "root",
			Group:        "postgres",
			Permissions:  "0640",
			ExpectedHash: HashString(initialContent),
		},
	}

	appErr := execEngine.executeOperation(context.Background(), op, target, os.Getenv)
	if appErr == nil {
		t.Fatalf("expected error on syntax error in pg_file_settings")
	}

	if appErr.Code != "postgres_setting_error" {
		t.Errorf("expected error code postgres_setting_error, got: %s", appErr.Code)
	}

	// Verify safe rollback: previous content was restored byte-for-byte!
	restoredContent, readErr := os.ReadFile(confPath)
	if readErr != nil {
		t.Fatalf("failed reading rolled back file: %v", readErr)
	}
	if string(restoredContent) != initialContent {
		t.Errorf("expected rolled back file to contain initial content, got: %q", string(restoredContent))
	}
}

func TestExecuteOperation_PostgresConfigWrite_Shadowed_RollsBack(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "99-pgsafe.conf")

	mockC := &internalMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", SourceFile: confPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", SourceFile: confPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", SourceFile: "/etc/postgresql/16/main/conf.d/zz-other.conf", SeqNo: 10, Applied: true}, // Shadowed!
		},
	}

	target := domain.ClusterIdentifier{
		MajorVersion:     16,
		ClusterName:      "main",
		ServiceUnit:      "postgresql@16-main.service",
		SystemIdentifier: "1234567890",
		SocketDirectory:  tempDir,
		Port:             5432,
		ClusterUser:      "postgres",
	}

	execEngine := &Executor{
		Connector: func(ctx context.Context, connString string) (postgres.Connection, error) {
			return mockC, nil
		},
	}

	op := domain.Operation{
		ID:       "write_postgres_conf",
		Kind:     domain.OpPostgresConfigWrite,
		Category: domain.CategoryPostgres,
		Action:   domain.ActionAdd,
		PostgresConfig: &domain.PostgresConfigOperation{
			Path:         confPath,
			Content:      "wal_level = 'replica'\narchive_mode = 'on'\narchive_command = 'test'\n",
			Owner:        "root",
			Group:        "postgres",
			Permissions:  "0640",
			MustNotExist: true,
		},
	}

	appErr := execEngine.executeOperation(context.Background(), op, target, os.Getenv)
	if appErr == nil {
		t.Fatalf("expected error on shadowed setting in pg_file_settings")
	}

	if appErr.Code != "postgres_setting_shadowed" {
		t.Errorf("expected error code postgres_setting_shadowed, got: %s", appErr.Code)
	}

	// Verify safe rollback: freshly created file was removed!
	if _, statErr := os.Stat(confPath); !os.IsNotExist(statErr) {
		t.Errorf("expected candidate file to be removed on fresh rollback")
	}
}
