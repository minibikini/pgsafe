package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/postgres"
)

func init() {
	// For local and non-root unit tests, allow chown and mock lookups without error
	if os.Geteuid() != 0 {
		ChownFunc = func(path string, uid, gid int) error {
			return nil
		}
		LookupUID = func(name string) (int, error) {
			return os.Getuid(), nil
		}
		LookupGID = func(name string) (int, error) {
			return os.Getgid(), nil
		}
	}
}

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
	if len(dest) >= 6 {
		if name, ok := dest[0].(*string); ok {
			*name = e.Name
		}
		if set, ok := dest[1].(*string); ok {
			*set = e.Setting
		}
		if sf, ok := dest[2].(*string); ok {
			*sf = e.SourceFile
		}
		if errStr, ok := dest[3].(*string); ok {
			*errStr = e.Error
		}
		if seqno, ok := dest[4].(*int); ok {
			*seqno = e.SeqNo
		}
		if applied, ok := dest[5].(*bool); ok {
			*applied = e.Applied
		}
	}
	return nil
}

func testPostcond(path string) *domain.PostgresPostcondition {
	return &domain.PostgresPostcondition{
		ConfigPath: path,
		Stanza:     "main",
		Settings: []domain.ExpectedSetting{
			{Name: "wal_level", Value: "replica"},
			{Name: "archive_mode", Value: "on"},
			{Name: "archive_command", Value: "test"},
		},
	}
}

func testPlanDoc(target domain.ClusterIdentifier, postcond *domain.PostgresPostcondition) domain.PlanDocument {
	return domain.PlanDocument{
		SchemaVersion:         2,
		TargetCluster:         target,
		PostgresPostcondition: postcond,
	}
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
				Setting:    "",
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
			Settings: []domain.PostgresSettingOperation{
				{Name: "wal_level", After: "replica"},
				{Name: "archive_mode", After: "on"},
				{Name: "archive_command", After: "test"},
			},
		},
	}

	appErr := execEngine.executeOperation(context.Background(), op, testPlanDoc(target, testPostcond(confPath)), os.Getenv)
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
			{Name: "wal_level", Setting: "replica", SourceFile: confPath, SeqNo: 1, Applied: true},
			{Name: "archive_mode", Setting: "on", SourceFile: confPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: "test", SourceFile: "/etc/postgresql/16/main/conf.d/zz-other.conf", SeqNo: 10, Applied: true}, // Shadowed!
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
			Settings: []domain.PostgresSettingOperation{
				{Name: "wal_level", After: "replica"},
				{Name: "archive_mode", After: "on"},
				{Name: "archive_command", After: "test"},
			},
		},
	}

	appErr := execEngine.executeOperation(context.Background(), op, testPlanDoc(target, testPostcond(confPath)), os.Getenv)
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

func TestExecuteOperation_PostgresConfigWrite_ValueMismatch_RollsBack(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "99-pgsafe.conf")

	// TOCTOU scenario: 99-pgsafe.conf was modified concurrently to wal_level='minimal'
	mockC := &internalMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "wal_level", Setting: "minimal", SourceFile: confPath, SeqNo: 1, Applied: true}, // Mismatch!
			{Name: "archive_mode", Setting: "on", SourceFile: confPath, SeqNo: 2, Applied: true},
			{Name: "archive_command", Setting: "test", SourceFile: confPath, SeqNo: 3, Applied: true},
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
			Settings: []domain.PostgresSettingOperation{
				{Name: "wal_level", After: "replica"},
				{Name: "archive_mode", After: "on"},
				{Name: "archive_command", After: "test"},
			},
		},
	}

	appErr := execEngine.executeOperation(context.Background(), op, testPlanDoc(target, testPostcond(confPath)), os.Getenv)
	if appErr == nil {
		t.Fatalf("expected error on value mismatch in pg_file_settings")
	}

	if appErr.Code != "postgres_setting_value_mismatch" {
		t.Errorf("expected error code postgres_setting_value_mismatch, got: %s", appErr.Code)
	}

	// Verify safe rollback: candidate file was removed
	if _, statErr := os.Stat(confPath); !os.IsNotExist(statErr) {
		t.Errorf("expected candidate file to be removed on fresh rollback")
	}
}

func TestExecuteOperation_PostgresConfigWrite_SnapshotFailure_AbortsWithoutMutation(t *testing.T) {
	tempDir := t.TempDir()
	// Target path is a directory, so ReadFile will fail
	dirAsPath := filepath.Join(tempDir, "unreadable_dir")
	if err := os.Mkdir(dirAsPath, 0755); err != nil {
		t.Fatalf("failed setup: %v", err)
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

	execEngine := &Executor{}

	op := domain.Operation{
		ID:       "write_postgres_conf",
		Kind:     domain.OpPostgresConfigWrite,
		Category: domain.CategoryPostgres,
		Action:   domain.ActionModify,
		PostgresConfig: &domain.PostgresConfigOperation{
			Path:         dirAsPath,
			Content:      "wal_level = 'replica'\n",
			Owner:        "root",
			Group:        "postgres",
			Permissions:  "0640",
		},
	}

	appErr := execEngine.executeOperation(context.Background(), op, testPlanDoc(target, testPostcond(dirAsPath)), os.Getenv)
	if appErr == nil {
		t.Fatalf("expected error on snapshot failure")
	}

	if appErr.Code != "postgres_config_snapshot_failed" {
		t.Errorf("expected error code postgres_config_snapshot_failed, got: %s", appErr.Code)
	}

	// Verify zero mutations: directory still exists undisturbed
	st, err := os.Stat(dirAsPath)
	if err != nil || !st.IsDir() {
		t.Errorf("expected directory to remain undisturbed")
	}
}

func TestExecuteOperation_PostgresConfigWrite_RollbackFailure_ReturnsFatalError(t *testing.T) {
	tempDir := t.TempDir()
	confPath := filepath.Join(tempDir, "99-pgsafe.conf")

	initialContent := "# initial safe config\nwal_level = 'replica'\n"
	if err := os.WriteFile(confPath, []byte(initialContent), 0640); err != nil {
		t.Fatalf("failed setup: %v", err)
	}

	// Mock validation error
	mockC := &internalMockConn{
		entries: []postgres.FileSettingEntry{
			{Name: "", SourceFile: confPath, Error: "syntax error", SeqNo: 1, Applied: false},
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

	// Intentionally make ChownFunc fail during restore to trigger rollback failure
	origChown := ChownFunc
	defer func() { ChownFunc = origChown }()

	callCount := 0
	ChownFunc = func(path string, uid, gid int) error {
		callCount++
		// First call is candidate write (succeed), second call is rollback restore (fail)
		if callCount > 1 {
			return errors.New("simulated I/O disk failure during rollback")
		}
		return nil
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
			Content:      "wal_level = 'replica'\nBROKEN\n",
			Owner:        "root",
			Group:        "postgres",
			Permissions:  "0640",
			ExpectedHash: HashString(initialContent),
			Settings: []domain.PostgresSettingOperation{
				{Name: "wal_level", After: "replica"},
				{Name: "archive_mode", After: "on"},
				{Name: "archive_command", After: "test"},
			},
		},
	}

	appErr := execEngine.executeOperation(context.Background(), op, testPlanDoc(target, testPostcond(confPath)), os.Getenv)
	if appErr == nil {
		t.Fatalf("expected error on rollback failure")
	}

	if appErr.Code != "postgres_config_rollback_failed" {
		t.Errorf("expected error code postgres_config_rollback_failed, got: %s", appErr.Code)
	}
	if !strings.Contains(appErr.Message, "simulated I/O disk failure") {
		t.Errorf("expected rollback error details in message, got: %s", appErr.Message)
	}
}

func TestSnapshotFile_SymlinkRejected(t *testing.T) {
	tempDir := t.TempDir()
	realFile := filepath.Join(tempDir, "real.conf")
	if err := os.WriteFile(realFile, []byte("wal_level = 'replica'\n"), 0640); err != nil {
		t.Fatalf("failed setup: %v", err)
	}

	linkFile := filepath.Join(tempDir, "symlink.conf")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatalf("failed creating symlink: %v", err)
	}

	_, err := SnapshotFile(linkFile)
	if err == nil {
		t.Fatalf("expected error when snapshotting symlink")
	}
	if !strings.Contains(err.Error(), "symlinks are not permitted") {
		t.Errorf("expected error about symlinks not permitted, got: %v", err)
	}
}
