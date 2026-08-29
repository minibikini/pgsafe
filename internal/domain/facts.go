package domain

import "time"

type Facts struct {
	Postgres   PostgresFacts   `json:"postgres"`
	WAL        WALFacts        `json:"wal"`
	PgBackRest PgBackRestFacts `json:"pgbackrest"`
	Recovery   RecoveryFacts   `json:"recovery"`
}

type PostgresFacts struct {
	Running       bool   `json:"running"`
	Inspectable   bool   `json:"inspectable,omitempty"`
	Version       string `json:"version,omitempty"`
	MajorVersion  int    `json:"major_version,omitempty"`
	DataDirectory string `json:"data_directory,omitempty"`
	Port          int    `json:"port,omitempty"`
	SystemUser    string `json:"system_user,omitempty"`
}

type WALFacts struct {
	Level          string     `json:"level,omitempty"`
	ArchiveMode    string     `json:"archive_mode,omitempty"`
	ArchiveCommand string     `json:"archive_command,omitempty"`
	LastArchivedAt *time.Time `json:"last_archived_at,omitempty"`
}

type PgBackRestFacts struct {
	Installed    bool          `json:"installed"`
	Version      string        `json:"version,omitempty"`
	Configured   bool          `json:"configured"`
	Stanza       string        `json:"stanza,omitempty"`
	RepositoryOK *bool         `json:"repository_ok,omitempty"`
	Backups      []BackupFacts `json:"backups,omitempty"`
}

type BackupFacts struct {
	Label     string    `json:"label"`
	Type      string    `json:"type"`
	StartedAt time.Time `json:"started_at"`
	StoppedAt time.Time `json:"stopped_at"`
}

type RecoveryFacts struct {
	LastDrill *DrillFacts `json:"last_drill,omitempty"`
}

type DrillFacts struct {
	Status     string    `json:"status"`
	FinishedAt time.Time `json:"finished_at"`
	RTOSeconds int64     `json:"rto_seconds"`
}
