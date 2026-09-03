package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
)

type Connection interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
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
	Runner          exec.CommandRunner
	Connector       Connector
	TargetSocketDir string
	TargetPort      int
	TargetConnStr   string
}

func NewInspector(runner exec.CommandRunner) *Inspector {
	return &Inspector{
		Runner:    runner,
		Connector: DefaultConnector,
	}
}

type InspectResult struct {
	Postgres domain.PostgresFacts `json:"postgres"`
	WAL      domain.WALFacts      `json:"wal"`
}

type DiscoveredSocket struct {
	Directory string
	Port      int
	OwnerUser string
}

func (i *Inspector) Inspect(ctx context.Context) (domain.PostgresFacts, domain.WALFacts, error) {
	pgFacts := domain.PostgresFacts{}
	walFacts := domain.WALFacts{}

	socketDir, port, clusterUser, connStrs, isRunning, err := i.resolveTarget(ctx)
	if err != nil {
		return pgFacts, walFacts, err
	}

	if !isRunning {
		pgFacts.Running = false
		pgFacts.Inspectable = false
		return pgFacts, walFacts, nil
	}

	pgFacts.Running = true
	pgFacts.SocketDirectory = socketDir
	pgFacts.Port = port
	pgFacts.ClusterUser = clusterUser

	// 1. Try direct connection with candidate strings for this specific target
	conn, lastErr := i.tryConnectWithCandidates(ctx, connStrs)
	if lastErr == nil && conn != nil {
		defer func() {
			_ = conn.Close(ctx)
		}()

		pgFacts, walFacts, err = i.inspectViaConnection(ctx, conn)
		if err == nil {
			pgFacts.Running = true
			pgFacts.Inspectable = true
			pgFacts.SocketDirectory = socketDir
			pgFacts.Port = port
			pgFacts.ClusterUser = clusterUser
			return pgFacts, walFacts, nil
		}
		lastErr = err
	}

	// 2. If direct connection failed (e.g. peer auth) and running as root on Linux, run privilege-separated helper
	if os.Geteuid() == 0 && i.Runner != nil && socketDir != "" && port > 0 {
		subFacts, subWAL, subErr := i.inspectViaPrivilegedHelper(ctx, clusterUser, socketDir, port)
		if subErr == nil && subFacts.Inspectable {
			subFacts.Running = true
			subFacts.SocketDirectory = socketDir
			subFacts.Port = port
			if subFacts.ClusterUser == "" {
				subFacts.ClusterUser = clusterUser
			}
			return subFacts, subWAL, nil
		}
		if subErr != nil {
			lastErr = fmt.Errorf("privileged helper failed: %w (direct error: %v)", subErr, lastErr)
		}
	}

	// Connection failed or inspection queries failed
	pgFacts.Running = isRunning
	pgFacts.Inspectable = false
	pgFacts.SocketDirectory = socketDir
	pgFacts.Port = port
	pgFacts.ClusterUser = clusterUser
	if lastErr != nil {
		pgFacts.InspectionError = fmt.Sprintf("inspection failed: %v", lastErr)
	}

	return pgFacts, walFacts, nil
}

func (i *Inspector) resolveTarget(ctx context.Context) (string, int, string, []string, bool, error) {
	// Custom PGSAFE_PGURL
	if pgURL := os.Getenv("PGSAFE_PGURL"); pgURL != "" {
		return "", 0, "postgres", []string{pgURL}, true, nil
	}

	// Explicit connection string
	if i.TargetConnStr != "" {
		return "", 0, "postgres", []string{i.TargetConnStr}, true, nil
	}

	// Explicit socket dir and port
	if i.TargetSocketDir != "" && i.TargetPort > 0 {
		clusterUser := i.getSocketOwner(filepath.Join(i.TargetSocketDir, fmt.Sprintf(".s.PGSQL.%d", i.TargetPort)))
		candidates := i.buildSocketConnCandidates(i.TargetSocketDir, i.TargetPort)
		return i.TargetSocketDir, i.TargetPort, clusterUser, candidates, true, nil
	}

	// Discover local sockets
	sockets := i.discoverSockets()
	if len(sockets) > 1 {
		var list []string
		for _, s := range sockets {
			list = append(list, fmt.Sprintf("%s:%d", s.Directory, s.Port))
		}
		return "", 0, "", nil, true, &domain.OpError{
			Code:    domain.ErrCodeClusterAmbiguous,
			Message: "multiple PostgreSQL clusters detected",
			Detail:  strings.Join(list, ", "),
		}
	}

	if len(sockets) == 1 {
		s := sockets[0]
		candidates := i.buildSocketConnCandidates(s.Directory, s.Port)
		return s.Directory, s.Port, s.OwnerUser, candidates, true, nil
	}

	// No sockets found; check if TCP 5432 is open
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	if c, err := d.DialContext(ctx, "tcp", "127.0.0.1:5432"); err == nil {
		_ = c.Close()
		candidates := i.buildTCPCandidates(5432)
		return "", 5432, "postgres", candidates, true, nil
	}

	// Check pg_isready / systemctl
	if i.isPostgresRunning(ctx) {
		candidates := i.buildTCPCandidates(5432)
		return "", 5432, "postgres", candidates, true, nil
	}

	return "", 0, "", nil, false, nil
}

func (i *Inspector) discoverSockets() []DiscoveredSocket {
	var results []DiscoveredSocket
	socketDirs := []string{"/var/run/postgresql", "/tmp", "/var/pgsql_socket"}

	for _, dir := range socketDirs {
		matches, err := filepath.Glob(filepath.Join(dir, ".s.PGSQL.*"))
		if err == nil {
			for _, m := range matches {
				base := filepath.Base(m)
				if strings.HasPrefix(base, ".s.PGSQL.") && !strings.HasSuffix(base, ".lock") {
					portStr := strings.TrimPrefix(base, ".s.PGSQL.")
					if p, err := strconv.Atoi(portStr); err == nil {
						owner := i.getSocketOwner(m)
						results = append(results, DiscoveredSocket{
							Directory: dir,
							Port:      p,
							OwnerUser: owner,
						})
					}
				}
			}
		}
	}
	return results
}

func (i *Inspector) getSocketOwner(socketPath string) string {
	if info, err := os.Stat(socketPath); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			if u, err := user.LookupId(strconv.Itoa(int(stat.Uid))); err == nil {
				return u.Username
			}
		}
	}
	return "postgres"
}

func (i *Inspector) buildSocketConnCandidates(dir string, port int) []string {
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

	var candidates []string
	for _, u := range users {
		candidates = append(candidates, fmt.Sprintf("host=%s port=%d user=%s dbname=%s", dir, port, u, dbName))
	}
	return candidates
}

func (i *Inspector) buildTCPCandidates(port int) []string {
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

	var candidates []string
	for _, u := range users {
		candidates = append(candidates, fmt.Sprintf("host=127.0.0.1 port=%d user=%s dbname=%s sslmode=disable", port, u, dbName))
	}
	return candidates
}

func (i *Inspector) tryConnectWithCandidates(ctx context.Context, candidates []string) (Connection, error) {
	connector := i.Connector
	if connector == nil {
		connector = DefaultConnector
	}

	var lastErr error
	for _, connStr := range candidates {
		connCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := connector(connCtx, connStr)
		cancel()
		if err == nil && conn != nil {
			return conn, nil
		}
		if err != nil {
			lastErr = err
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no candidates succeeded")
}

func (i *Inspector) inspectViaPrivilegedHelper(ctx context.Context, targetUser string, socketDir string, port int) (domain.PostgresFacts, domain.WALFacts, error) {
	if targetUser == "" {
		targetUser = "postgres"
	}

	selfExe, err := os.Executable()
	if err != nil {
		return domain.PostgresFacts{}, domain.WALFacts{}, fmt.Errorf("failed to get executable path: %w", err)
	}

	// Strictly execute runuser with explicit target socket and port - NO shell execution!
	res, err := i.Runner.Run(ctx, "runuser", "-u", targetUser, "--", selfExe, "__inspect-postgres", "--socket", socketDir, "--port", strconv.Itoa(port))
	if err != nil || res.ExitCode != 0 || len(res.Stdout) == 0 {
		errMsg := string(res.Stderr)
		return domain.PostgresFacts{}, domain.WALFacts{}, fmt.Errorf("runuser helper failed (code %d): %s", res.ExitCode, errMsg)
	}

	var result InspectResult
	if err := json.Unmarshal(res.Stdout, &result); err != nil {
		return domain.PostgresFacts{}, domain.WALFacts{}, fmt.Errorf("failed to decode helper JSON output: %w", err)
	}

	return result.Postgres, result.WAL, nil
}

func (i *Inspector) inspectViaConnection(ctx context.Context, conn Connection) (domain.PostgresFacts, domain.WALFacts, error) {
	var pgFacts domain.PostgresFacts
	var walFacts domain.WALFacts

	// 1. server_version (mandatory)
	var rawVersion string
	if err := conn.QueryRow(ctx, QueryServerVersion).Scan(&rawVersion); err != nil {
		return pgFacts, walFacts, fmt.Errorf("query server_version failed: %w", err)
	}
	verStr, major := ParseVersion(rawVersion)
	pgFacts.Version = verStr
	pgFacts.MajorVersion = major

	// 2. system_identifier (mandatory)
	var sysID string
	if err := conn.QueryRow(ctx, QuerySystemIdentifier).Scan(&sysID); err != nil {
		return pgFacts, walFacts, fmt.Errorf("query system_identifier failed: %w", err)
	}
	sysID = strings.TrimSpace(sysID)
	if sysID == "" {
		return pgFacts, walFacts, errors.New("system_identifier is empty")
	}
	pgFacts.SystemIdentifier = sysID

	// 3. data_directory (mandatory)
	var dataDir string
	if err := conn.QueryRow(ctx, QueryDataDirectory).Scan(&dataDir); err != nil {
		return pgFacts, walFacts, fmt.Errorf("query data_directory failed: %w", err)
	}
	pgFacts.DataDirectory = dataDir

	// 4. config_file & deterministic cluster identity resolution
	var configFile string
	if err := conn.QueryRow(ctx, QueryConfigFile).Scan(&configFile); err == nil {
		pgFacts.ConfigFile = strings.TrimSpace(configFile)
		if clusterName, serviceUnit, ok := ParseDebianClusterIdentity(configFile, pgFacts.MajorVersion); ok {
			pgFacts.ClusterName = clusterName
			pgFacts.ServiceUnit = serviceUnit
		}
	}

	// 5. port
	var portStr string
	if err := conn.QueryRow(ctx, QueryPort).Scan(&portStr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			pgFacts.Port = p
		}
	}
	if pgFacts.Port == 0 {
		pgFacts.Port = 5432
	}

	// 5. database_user
	var currUser string
	if err := conn.QueryRow(ctx, QueryCurrentUser).Scan(&currUser); err == nil {
		pgFacts.DatabaseUser = currUser
	}

	// 6. wal_level (mandatory)
	var walLevel string
	if err := conn.QueryRow(ctx, QueryWALLevel).Scan(&walLevel); err != nil {
		return pgFacts, walFacts, fmt.Errorf("query wal_level failed: %w", err)
	}
	walFacts.Level = strings.ToLower(walLevel)

	// 7. archive_mode (mandatory)
	var archiveMode string
	if err := conn.QueryRow(ctx, QueryArchiveMode).Scan(&archiveMode); err != nil {
		return pgFacts, walFacts, fmt.Errorf("query archive_mode failed: %w", err)
	}
	walFacts.ArchiveMode = strings.ToLower(archiveMode)

	// 8. archive_command
	var archiveCmd string
	if err := conn.QueryRow(ctx, QueryArchiveCommand).Scan(&archiveCmd); err == nil {
		walFacts.ArchiveCommand = strings.TrimSpace(archiveCmd)
	}

	// 9. last_archived_time
	var lastArchived *time.Time
	if err := conn.QueryRow(ctx, QueryLastArchived).Scan(&lastArchived); err == nil {
		walFacts.LastArchivedAt = lastArchived
	}

	// 10. setting_sources for wal_level, archive_mode, archive_command
	pgFacts.SettingSources = make(map[string]domain.SettingSourceFact)
	for _, param := range []string{"wal_level", "archive_mode", "archive_command"} {
		var name, val, src, srcFile, resetVal string
		var srcLine int
		q := fmt.Sprintf("SELECT name, setting, source, COALESCE(sourcefile, ''), COALESCE(sourceline, 0), COALESCE(reset_val, '') FROM pg_settings WHERE name = '%s';", param)
		if err := conn.QueryRow(ctx, q).Scan(&name, &val, &src, &srcFile, &srcLine, &resetVal); err == nil {
			if name == "archive_command" && strings.TrimSpace(val) == "(disabled)" {
				// In PostgreSQL, SHOW/pg_settings returns "(disabled)" when archive_mode=off.
				// If reset_val is non-empty, a foreign archive_command is configured!
				// Only when reset_val is empty is archive_command genuinely unconfigured/default.
				val = resetVal
			}
			pgFacts.SettingSources[param] = domain.SettingSourceFact{
				Name:       name,
				Value:      val,
				Source:     src,
				SourceFile: srcFile,
				SourceLine: srcLine,
			}
		}
	}

	// Resolve effective archive_command if SHOW returned "(disabled)"
	if walFacts.ArchiveCommand == "(disabled)" {
		if src, ok := pgFacts.SettingSources["archive_command"]; ok {
			walFacts.ArchiveCommand = src.Value
		} else {
			walFacts.ArchiveCommand = ""
		}
	}

	return pgFacts, walFacts, nil
}

func (i *Inspector) isPostgresRunning(ctx context.Context) bool {
	socketDirs := []string{"/var/run/postgresql", "/tmp"}
	for _, dir := range socketDirs {
		matches, err := filepath.Glob(filepath.Join(dir, ".s.PGSQL.*"))
		if err == nil {
			for _, m := range matches {
				if !strings.HasSuffix(m, ".lock") {
					return true
				}
			}
		}
	}

	d := net.Dialer{Timeout: 500 * time.Millisecond}
	if c, err := d.DialContext(ctx, "tcp", "127.0.0.1:5432"); err == nil {
		_ = c.Close()
		return true
	}

	if i.Runner != nil {
		res, err := i.Runner.Run(ctx, "pg_isready")
		if err == nil && (res.ExitCode == 0 || res.ExitCode == 1) {
			return true
		}

		res, err = i.Runner.Run(ctx, "systemctl", "is-active", "postgresql")
		if err == nil && strings.TrimSpace(string(res.Stdout)) == "active" {
			return true
		}
	}

	return false
}

func FetchFileSettings(ctx context.Context, socketDir string, port int) ([]FileSettingEntry, error) {
	connStr := fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable", socketDir, port)
	config, err := pgx.ParseConfig(connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse connection config: %w", err)
	}
	config.ConnectTimeout = 3 * time.Second

	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("connection to target cluster failed: %w", err)
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	rows, err := conn.Query(ctx, QueryFileSettings)
	if err != nil {
		return nil, fmt.Errorf("QueryFileSettings failed: %w", err)
	}
	defer rows.Close()

	var entries []FileSettingEntry
	for rows.Next() {
		var e FileSettingEntry
		if err := rows.Scan(&e.Name, &e.Setting, &e.SourceFile, &e.Error, &e.SeqNo, &e.Applied); err != nil {
			return nil, fmt.Errorf("scan file setting row failed: %w", err)
		}
		entries = append(entries, e)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows iteration error: %w", err)
	}

	return entries, nil
}
