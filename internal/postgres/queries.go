package postgres

import (
	"strconv"
	"strings"
)

const (
	QueryServerVersion    = "SHOW server_version;"
	QueryDataDirectory    = "SHOW data_directory;"
	QueryPort             = "SHOW port;"
	QueryWALLevel         = "SHOW wal_level;"
	QueryArchiveMode      = "SHOW archive_mode;"
	QueryArchiveCommand   = "SHOW archive_command;"
	QueryCurrentUser      = "SELECT current_user;"
	QuerySystemIdentifier = "SELECT system_identifier::text FROM pg_control_system();"
	QueryLastArchived     = "SELECT last_archived_time FROM pg_stat_archiver;"
)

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
