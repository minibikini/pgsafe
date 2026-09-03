package postgres

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	QueryServerVersion    = "SHOW server_version;"
	QueryDataDirectory    = "SHOW data_directory;"
	QueryConfigFile       = "SHOW config_file;"
	QueryPort             = "SHOW port;"
	QueryWALLevel         = "SHOW wal_level;"
	QueryArchiveMode      = "SHOW archive_mode;"
	QueryArchiveCommand   = "SHOW archive_command;"
	QueryCurrentUser      = "SELECT current_user;"
	QuerySystemIdentifier = "SELECT system_identifier::text FROM pg_control_system();"
	QueryLastArchived     = "SELECT last_archived_time FROM pg_stat_archiver;"
	QuerySettingSources   = `
SELECT name, setting, source, COALESCE(sourcefile, ''), COALESCE(sourceline, 0), COALESCE(reset_val, '')
FROM pg_settings
WHERE name IN ('wal_level', 'archive_mode', 'archive_command');`
	QueryFileSettings = `
SELECT COALESCE(name, ''), COALESCE(setting, ''), COALESCE(sourcefile, ''), COALESCE(error, ''), seqno, applied
FROM pg_file_settings
WHERE error IS NOT NULL
   OR name IN ('wal_level', 'archive_mode', 'archive_command')
ORDER BY seqno ASC;`
)

type FileSettingEntry struct {
	Name       string `json:"name"`
	Setting    string `json:"setting"`
	SourceFile string `json:"source_file"`
	Error      string `json:"error"`
	SeqNo      int    `json:"seq_no"`
	Applied    bool   `json:"applied"`
}

// ParseVersion extracts clean version string and integer major version.
// E.g. "18.2 (Debian 18.2-1.pgdg120+1)" -> "18.2", 18
// "16.1" -> "16.1", 16
func ParseVersion(raw string) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}

	parts := strings.Fields(raw)
	verStr := parts[0]

	// Extract major version
	dotIdx := strings.Index(verStr, ".")
	majorPart := verStr
	if dotIdx > 0 {
		majorPart = verStr[:dotIdx]
	}

	major, err := strconv.Atoi(majorPart)
	if err != nil {
		return verStr, 0
	}

	return verStr, major
}

// ParseDebianClusterIdentity parses canonical Debian/Ubuntu config path
// E.g. "/etc/postgresql/16/main/postgresql.conf" -> major=16, cluster="main", serviceUnit="postgresql@16-main.service", ok=true
func ParseDebianClusterIdentity(configFile string, majorVersion int) (string, string, bool) {
	configFile = strings.TrimSpace(configFile)
	prefix := "/etc/postgresql/"
	if !strings.HasPrefix(configFile, prefix) || !strings.HasSuffix(configFile, "/postgresql.conf") {
		return "", "", false
	}

	trimmed := strings.TrimPrefix(configFile, prefix)
	trimmed = strings.TrimSuffix(trimmed, "/postgresql.conf")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		return "", "", false
	}

	verStr := parts[0]
	clusterName := parts[1]

	if clusterName == "" {
		return "", "", false
	}

	verNum, err := strconv.Atoi(verStr)
	if err != nil || (majorVersion > 0 && verNum != majorVersion) {
		return "", "", false
	}

	serviceUnit := fmt.Sprintf("postgresql@%d-%s.service", verNum, clusterName)
	return clusterName, serviceUnit, true
}
