package postgres

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
)

type Connection interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Close(ctx context.Context) error
}

type Connector func(ctx context.Context, connString string) (Connection, error)

func DefaultConnector(ctx context.Context, connString string) (Connection, error) {
	config, err := pgx.ParseConfig(connString)
	if err != nil {
		return nil, err
	}
	config.ConnectTimeout = 2 * time.Second
	return pgx.ConnectConfig(ctx, config)
}

type Inspector struct {
	Runner    exec.CommandRunner
	Connector Connector
}

func NewInspector(runner exec.CommandRunner) *Inspector {
	return &Inspector{
		Runner:    runner,
		Connector: DefaultConnector,
	}
}

func (i *Inspector) Inspect(ctx context.Context) (domain.PostgresFacts, domain.WALFacts, error) {
	pgFacts := domain.PostgresFacts{}
	walFacts := domain.WALFacts{}

	conn, err := i.tryConnect(ctx)
	if err == nil && conn != nil {
		defer func() {
			_ = conn.Close(ctx)
		}()

		pgFacts, walFacts, err = i.inspectViaConnection(ctx, conn)
		if err == nil {
			pgFacts.Running = true
			pgFacts.Inspectable = true
			return pgFacts, walFacts, nil
		}
	}

	// Connection failed; check if postgres is running but uninspectable
	if i.isPostgresRunning(ctx) {
		pgFacts.Running = true
		pgFacts.Inspectable = false
		return pgFacts, walFacts, nil
	}

	pgFacts.Running = false
	pgFacts.Inspectable = false
	return pgFacts, walFacts, nil
}

func (i *Inspector) tryConnect(ctx context.Context) (Connection, error) {
	connector := i.Connector
	if connector == nil {
		connector = DefaultConnector
	}

	candidateStrings := i.buildCandidateConnStrings()

	for _, connStr := range candidateStrings {
		connCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := connector(connCtx, connStr)
		cancel()
		if err == nil && conn != nil {
			return conn, nil
		}
	}

	return nil, fmt.Errorf("could not connect to PostgreSQL via any candidate")
}

func (i *Inspector) buildCandidateConnStrings() []string {
	var candidates []string

	// Custom environment overrides if present
	if pgURL := os.Getenv("PGSAFE_PGURL"); pgURL != "" {
		candidates = append(candidates, pgURL)
	}

	var users []string
	if u := os.Getenv("PGUSER"); u != "" {
		users = append(users, u)
	}
	users = append(users, "postgres")
	if currentUser, err := user.Current(); err == nil && currentUser.Username != "postgres" {
		users = append(users, currentUser.Username)
	}

	dbName := "postgres"
	if db := os.Getenv("PGDATABASE"); db != "" {
		dbName = db
	}

	// 1. Check socket directories
	socketDirs := []string{"/var/run/postgresql", "/tmp", "/var/pgsql_socket"}
	for _, dir := range socketDirs {
		if _, err := os.Stat(dir); err == nil {
			for _, u := range users {
				candidates = append(candidates, fmt.Sprintf("host=%s user=%s dbname=%s", dir, u, dbName))
			}
		}
	}

	// 2. TCP fallback (localhost:5432)
	for _, u := range users {
		candidates = append(candidates, fmt.Sprintf("host=127.0.0.1 port=5432 user=%s dbname=%s sslmode=disable", u, dbName))
	}

	return candidates
}

func (i *Inspector) inspectViaConnection(ctx context.Context, conn Connection) (domain.PostgresFacts, domain.WALFacts, error) {
	var pgFacts domain.PostgresFacts
	var walFacts domain.WALFacts

	// 1. server_version
	var rawVersion string
	if err := conn.QueryRow(ctx, QueryServerVersion).Scan(&rawVersion); err != nil {
		return pgFacts, walFacts, err
	}
	verStr, major := ParseVersion(rawVersion)
	pgFacts.Version = verStr
	pgFacts.MajorVersion = major

	// 2. data_directory
	var dataDir string
	if err := conn.QueryRow(ctx, QueryDataDirectory).Scan(&dataDir); err == nil {
		pgFacts.DataDirectory = dataDir
	}

	// 3. port
	var portStr string
	if err := conn.QueryRow(ctx, QueryPort).Scan(&portStr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			pgFacts.Port = p
		}
	}
	if pgFacts.Port == 0 {
		pgFacts.Port = 5432
	}

	// 4. system_user / current_user
	var currUser string
	if err := conn.QueryRow(ctx, QueryCurrentUser).Scan(&currUser); err == nil {
		pgFacts.SystemUser = currUser
	}
	if pgFacts.SystemUser == "" {
		pgFacts.SystemUser = "postgres"
	}

	// 5. wal_level
	var walLevel string
	if err := conn.QueryRow(ctx, QueryWALLevel).Scan(&walLevel); err == nil {
		walFacts.Level = strings.ToLower(walLevel)
	}

	// 6. archive_mode
	var archiveMode string
	if err := conn.QueryRow(ctx, QueryArchiveMode).Scan(&archiveMode); err == nil {
		walFacts.ArchiveMode = strings.ToLower(archiveMode)
	}

	// 7. archive_command
	var archiveCmd string
	if err := conn.QueryRow(ctx, QueryArchiveCommand).Scan(&archiveCmd); err == nil {
		walFacts.ArchiveCommand = archiveCmd
	}

	// 8. last_archived_time
	var lastArchived *time.Time
	if err := conn.QueryRow(ctx, QueryLastArchived).Scan(&lastArchived); err == nil {
		walFacts.LastArchivedAt = lastArchived
	}

	return pgFacts, walFacts, nil
}

func (i *Inspector) isPostgresRunning(ctx context.Context) bool {
	// Check socket files
	socketDirs := []string{"/var/run/postgresql", "/tmp"}
	for _, dir := range socketDirs {
		matches, err := filepath.Glob(filepath.Join(dir, ".s.PGSQL.*"))
		if err == nil {
			for _, m := range matches {
				// Avoid lock files (.s.PGSQL.5432.lock)
				if !strings.HasSuffix(m, ".lock") {
					return true
				}
			}
		}
	}

	// Check if TCP 5432 is open
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	if c, err := d.DialContext(ctx, "tcp", "127.0.0.1:5432"); err == nil {
		_ = c.Close()
		return true
	}

	// Check pg_isready if available
	if i.Runner != nil {
		res, err := i.Runner.Run(ctx, "pg_isready")
		if err == nil && (res.ExitCode == 0 || res.ExitCode == 1) {
			return true
		}

		// Check systemctl
		res, err = i.Runner.Run(ctx, "systemctl", "is-active", "postgresql")
		if err == nil && strings.TrimSpace(string(res.Stdout)) == "active" {
			return true
		}
	}

	return false
}
