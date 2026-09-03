package domain

import "time"

type Facts struct {
	Postgres   PostgresFacts   `json:"postgres"`
	WAL        WALFacts        `json:"wal"`
	PgBackRest PgBackRestFacts `json:"pgbackrest"`
	Recovery   RecoveryFacts   `json:"recovery"`
}

type SettingSourceFact struct {
	Name       string `json:"name"`
	Value      string `json:"value"`
	Source     string `json:"source"`
	SourceFile string `json:"source_file,omitempty"`
	SourceLine int    `json:"source_line,omitempty"`
}

type PostgresFacts struct {
	Running             bool                         `json:"running"`
	Inspectable         bool                         `json:"inspectable,omitempty"`
	Version             string                       `json:"version,omitempty"`
	MajorVersion        int                          `json:"major_version,omitempty"`
	SystemIdentifier    string                       `json:"system_identifier,omitempty"`
	ConfigFile          string                       `json:"config_file,omitempty"`
	ClusterName         string                       `json:"cluster_name,omitempty"` // e.g. "main" (only if deterministically verified)
	ServiceUnit         string                       `json:"service_unit,omitempty"`  // e.g. "postgresql@16-main.service"
	DataDirectory       string                       `json:"data_directory,omitempty"`
	SocketDirectory     string                       `json:"socket_directory,omitempty"`
	Port                int                          `json:"port,omitempty"`
	DatabaseUser        string                       `json:"database_user,omitempty"`
	ClusterUser         string                       `json:"cluster_user,omitempty"`
	IncludeDirAvailable bool                         `json:"include_dir_available,omitempty"`
	SettingSources      map[string]SettingSourceFact `json:"setting_sources,omitempty"`
	InspectionError     string                       `json:"inspection_error,omitempty"`
}

type WALFacts struct {
	Level           string     `json:"level,omitempty"`
	ArchiveMode     string     `json:"archive_mode,omitempty"`
	ArchiveCommand  string     `json:"archive_command,omitempty"`
	LastArchivedAt  *time.Time `json:"last_archived_at,omitempty"`
	InspectionError string     `json:"inspection_error,omitempty"`
}

type StanzaMatchStatus string

const (
	StanzaMatchNone      StanzaMatchStatus = ""
	StanzaMatchMatched   StanzaMatchStatus = "matched"
	StanzaMatchMissing   StanzaMatchStatus = "missing"
	StanzaMatchMismatch  StanzaMatchStatus = "mismatch"
	StanzaMatchAmbiguous StanzaMatchStatus = "ambiguous"
)

type PgBackRestFacts struct {
	Installed        bool              `json:"installed"`
	Version          string            `json:"version,omitempty"`
	Configured       bool              `json:"configured"`
	Stanza           string            `json:"stanza,omitempty"`
	SystemIdentifier string            `json:"system_identifier,omitempty"`
	MatchStatus      StanzaMatchStatus `json:"match_status,omitempty"`
	RepositoryOK     *bool             `json:"repository_ok,omitempty"`
	Backups          []BackupFacts     `json:"backups,omitempty"`
	InspectionError  string            `json:"inspection_error,omitempty"`
}

type BackupFacts struct {
	Label     string    `json:"label"`
	Type      string    `json:"type"`
	StartedAt time.Time `json:"started_at"`
	StoppedAt time.Time `json:"stopped_at"`
	LSNStart  string    `json:"lsn_start,omitempty"`
	LSNStop   string    `json:"lsn_stop,omitempty"`
	SizeBytes int64     `json:"size_bytes,omitempty"`
}

// FindLatestBackup deterministically selects the latest backup by StoppedAt timestamp
// with a deterministic backup label tie-break.
func FindLatestBackup(backups []BackupFacts) *BackupFacts {
	var latest *BackupFacts
	for i := range backups {
		b := &backups[i]
		if latest == nil {
			latest = b
			continue
		}
		if b.StoppedAt.After(latest.StoppedAt) {
			latest = b
		} else if b.StoppedAt.Equal(latest.StoppedAt) {
			if b.Label > latest.Label {
				latest = b
			}
		}
	}
	return latest
}

type RecoveryFacts struct {
	LastDrill       *DrillFacts `json:"last_drill,omitempty"`
	InspectionError string      `json:"inspection_error,omitempty"`
}

type DrillFacts struct {
	SchemaVersion    int       `json:"schema_version,omitempty"`
	Status           string    `json:"status"`
	FinishedAt       time.Time `json:"finished_at"`
	RTOSeconds       int64     `json:"rto_seconds"`
	SystemIdentifier string    `json:"system_identifier,omitempty"`
	BackupLabel      string    `json:"backup_label,omitempty"`
	ToolVersion      string    `json:"tool_version,omitempty"`
}
