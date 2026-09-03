package domain

import "time"

var (
	PostgresConfigBaseDir     = "/etc/postgresql"
	ManagedConfFilePath       = "/etc/pgbackrest/conf.d/pgsafe.conf"
	ManagedSecretsFilePath    = "/etc/pgbackrest/conf.d/pgsafe-secrets.conf"
	DefaultPgBackRestConfPath = "/etc/pgbackrest.conf"
)

type OperationKind string

const (
	OpPackageInstall                 OperationKind = "package.install"
	OpPgBackRestDefaultConfigRemove  OperationKind = "pgbackrest.default_config_remove"
	OpPostgresConfigWrite            OperationKind = "postgres.config_write"
	OpFileWrite                      OperationKind = "file.write"
	OpSecretMaterialize              OperationKind = "secret.materialize"
	OpSecretRemove                   OperationKind = "secret.remove"
	OpStanzaCreate                   OperationKind = "pgbackrest.stanza_create"
	OpSystemdUnitWrite               OperationKind = "systemd.unit_write"
	OpSystemdDaemonReload            OperationKind = "systemd.daemon_reload"
	OpSystemdUnitEnableStart         OperationKind = "systemd.unit_enable_start"
	OpServiceRestart                 OperationKind = "service.restart"
	OpServiceReload                  OperationKind = "service.reload"
)

type OperationCategory string

const (
	CategoryPackages   OperationCategory = "packages"
	CategoryPostgres   OperationCategory = "postgresql"
	CategoryFiles      OperationCategory = "files"
	CategorySecrets    OperationCategory = "secrets"
	CategoryRepository OperationCategory = "repository"
	CategoryScheduling OperationCategory = "scheduling"
	CategoryService    OperationCategory = "service"
)

type OperationAction string

const (
	ActionAdd    OperationAction = "add"
	ActionModify OperationAction = "modify"
	ActionRemove OperationAction = "remove"
)

type ApplyMode string

const (
	ApplyImmediate ApplyMode = "immediate"
	ApplyReload    ApplyMode = "reload"
	ApplyRestart   ApplyMode = "restart"
)

type FileState struct {
	Exists      bool   `json:"exists"`
	SHA256      string `json:"sha256,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Group       string `json:"group,omitempty"`
	Permissions string `json:"permissions,omitempty"`
}

type PackageOperation struct {
	Name    string `json:"name"`
	Manager string `json:"manager,omitempty"` // e.g. "apt"
}

type PostgresSettingOperation struct {
	Name            string    `json:"name"`
	Before          string    `json:"before"`
	After           string    `json:"after"`
	ApplyMode       ApplyMode `json:"apply_mode"`
	RequiresRestart bool      `json:"requires_restart"`
}

type PostgresConfigOperation struct {
	Path            string                     `json:"path"`
	Content         string                     `json:"content"`
	Owner           string                     `json:"owner"`
	Group           string                     `json:"group"`
	Permissions     string                     `json:"permissions"`
	ExpectedHash    string                     `json:"expected_hash,omitempty"`
	MustNotExist    bool                       `json:"must_not_exist,omitempty"`
	Before          FileState                  `json:"before,omitempty"`
	Settings        []PostgresSettingOperation `json:"settings"`
	RequiresRestart bool                       `json:"requires_restart"`
	RequiresReload  bool                       `json:"requires_reload"`
}

type SecretBinding struct {
	SourceEnv         string `json:"source_env"`
	TargetKey         string `json:"target_key"`
	SourceFingerprint string `json:"source_fingerprint"` // sha256 of secret value (never plaintext)
}

type FileOperation struct {
	Path         string    `json:"path"`
	Content      string    `json:"content"`
	Owner        string    `json:"owner,omitempty"`
	Group        string    `json:"group,omitempty"`
	Permissions  string    `json:"permissions,omitempty"` // e.g. "0640"
	ExpectedHash string    `json:"expected_hash,omitempty"`
	MustNotExist bool      `json:"must_not_exist,omitempty"`
	Before       FileState `json:"before,omitempty"`
}

type SecretMaterializeOperation struct {
	Path         string          `json:"path"`
	Owner        string          `json:"owner,omitempty"`
	Group        string          `json:"group,omitempty"`
	Permissions  string          `json:"permissions,omitempty"` // e.g. "0640"
	Bindings     []SecretBinding `json:"bindings"`
	ExpectedHash string          `json:"expected_hash,omitempty"`
	MustNotExist bool            `json:"must_not_exist,omitempty"`
	Before       FileState       `json:"before,omitempty"`
}

type SecretRemoveOperation struct {
	Path         string    `json:"path"`
	ExpectedHash string    `json:"expected_hash,omitempty"`
	Before       FileState `json:"before,omitempty"`
}

type StanzaOperation struct {
	Stanza                 string `json:"stanza"`
	TargetSystemIdentifier string `json:"target_system_identifier"`
}

type SystemdOperation struct {
	UnitName     string    `json:"unit_name"`
	UnitType     string    `json:"unit_type,omitempty"` // "service" or "timer"
	Content      string    `json:"content,omitempty"`
	OnCalendar   string    `json:"on_calendar,omitempty"`
	Enabled      bool      `json:"enabled,omitempty"`
	Active       bool      `json:"active,omitempty"`
	ExpectedHash string    `json:"expected_hash,omitempty"`
	MustNotExist bool      `json:"must_not_exist,omitempty"`
	Before       FileState `json:"before,omitempty"`
}

type DefaultConfigRemoveOperation struct {
	Path string `json:"path"`
}

type ServiceOperation struct {
	ServiceName string `json:"service_name"`           // e.g. "postgresql@16-main.service"
	ClusterName string `json:"cluster_name,omitempty"` // e.g. "16/main"
	Action      string `json:"action"`                 // "restart" or "reload"
}

type Operation struct {
	ID                  string                        `json:"id"`
	Kind                OperationKind                 `json:"kind"`
	Category            OperationCategory             `json:"category"`
	Action              OperationAction               `json:"action"`
	Summary             string                        `json:"summary"`
	RequiresRestart     bool                          `json:"requires_restart,omitempty"`
	RequiresReload      bool                          `json:"requires_reload,omitempty"`
	Package             *PackageOperation             `json:"package,omitempty"`
	DefaultConfigRemove *DefaultConfigRemoveOperation `json:"default_config_remove,omitempty"`
	PostgresConfig      *PostgresConfigOperation      `json:"postgres_config,omitempty"`
	File                *FileOperation                `json:"file,omitempty"`
	SecretMaterialize   *SecretMaterializeOperation   `json:"secret_materialize,omitempty"`
	SecretRemove        *SecretRemoveOperation        `json:"secret_remove,omitempty"`
	Stanza              *StanzaOperation              `json:"stanza,omitempty"`
	Systemd             *SystemdOperation             `json:"systemd,omitempty"`
	Service             *ServiceOperation             `json:"service,omitempty"`
}

type RepositoryType string

const (
	RepoTypeS3    RepositoryType = "s3"
	RepoTypePosix RepositoryType = "posix"
)

type S3AuthType string

const (
	S3AuthAuto   S3AuthType = "auto"   // IAM role / EC2 / ECS metadata (repo1-s3-key-type=auto)
	S3AuthShared S3AuthType = "shared" // Standard AWS key / secret (repo1-s3-key-type=shared)
)

type RepositoryConfig struct {
	Type        RepositoryType `json:"type"` // "s3" or "posix"
	Bucket      string         `json:"bucket,omitempty"`
	Prefix      string         `json:"prefix,omitempty"`
	Region      string         `json:"region,omitempty"`
	Endpoint    string         `json:"endpoint,omitempty"`
	S3Auth      S3AuthType     `json:"s3_auth,omitempty"`       // "auto" or "shared"
	S3KeyEnv    string         `json:"s3_key_env,omitempty"`    // reference only: "AWS_ACCESS_KEY_ID"
	S3SecretEnv string         `json:"s3_secret_env,omitempty"` // reference only: "AWS_SECRET_ACCESS_KEY"
	PosixPath   string         `json:"posix_path,omitempty"`    // only for RepoTypePosix
}

type BackupSchedule struct {
	FullOnCalendar string `json:"full_on_calendar"` // e.g. "Sun *-*-* 02:00:00"
	DiffOnCalendar string `json:"diff_on_calendar"` // e.g. "Mon..Sat *-*-* 02:00:00"
}

type DesiredConfig struct {
	Stanza        string           `json:"stanza"`
	Repository    RepositoryConfig `json:"repository"`
	RetentionFull int              `json:"retention_full"`
	RetentionDiff int              `json:"retention_diff"`
	Schedule      BackupSchedule   `json:"schedule"`
}

type ConfigState struct {
	ManagedFileExists bool              `json:"managed_file_exists"`
	ManagedFilePath   string            `json:"managed_file_path"`
	DefaultFileExists bool              `json:"default_file_exists"`
	DefaultFilePath   string            `json:"default_file_path,omitempty"`
	ManagedContent    string            `json:"managed_content,omitempty"`
	ManagedHash       string            `json:"managed_hash,omitempty"`
	Owner             string            `json:"owner,omitempty"`
	Group             string            `json:"group,omitempty"`
	Permissions       string            `json:"permissions,omitempty"`
	EffectiveConfig   map[string]string `json:"effective_config,omitempty"`
	InspectionError   string            `json:"inspection_error,omitempty"`
}

type PostgresConfigState struct {
	Exists          bool   `json:"exists"`
	Path            string `json:"path"`
	Content         string `json:"content,omitempty"`
	Hash            string `json:"hash,omitempty"`
	Owner           string `json:"owner,omitempty"`
	Group           string `json:"group,omitempty"`
	Permissions     string `json:"permissions,omitempty"`
	IncludeDirFound bool   `json:"include_dir_found"`
	InspectionError string `json:"inspection_error,omitempty"`
}

type SecretConfigState struct {
	Exists          bool   `json:"exists"`
	Path            string `json:"path"`
	Hash            string `json:"hash,omitempty"`
	Owner           string `json:"owner,omitempty"`
	Group           string `json:"group,omitempty"`
	Permissions     string `json:"permissions,omitempty"`
	InspectionError string `json:"inspection_error,omitempty"`
}

type ResolvedSecretBinding struct {
	SourceEnv         string `json:"source_env"`
	TargetKey         string `json:"target_key"`
	SourceFingerprint string `json:"source_fingerprint"` // sha256 of value (never plaintext)
	MatchesExisting   bool   `json:"matches_existing"`   // true if value in existing file matches source env
}

type SecretSourceState struct {
	Available              bool                    `json:"available"`
	UnavailableEnv         string                  `json:"unavailable_env,omitempty"`
	ExistingContentMatches bool                    `json:"existing_content_matches"`
	Bindings               []ResolvedSecretBinding `json:"bindings,omitempty"`
	InspectionError        string                  `json:"inspection_error,omitempty"`
}

type UnitState struct {
	Exists          bool   `json:"exists"`
	Enabled         bool   `json:"enabled"`
	Active          bool   `json:"active"`
	Content         string `json:"content,omitempty"`
	Hash            string `json:"hash,omitempty"`
	Owner           string `json:"owner,omitempty"`
	Group           string `json:"group,omitempty"`
	Permissions     string `json:"permissions,omitempty"`
	InspectionError string `json:"inspection_error,omitempty"`
}

type SystemdState struct {
	FullService UnitState `json:"full_service"`
	FullTimer   UnitState `json:"full_timer"`
	DiffService UnitState `json:"diff_service"`
	DiffTimer   UnitState `json:"diff_timer"`
}

type HostFacts struct {
	OSFamily            string              `json:"os_family"` // "debian", "ubuntu", "unsupported"
	PkgManager          string              `json:"pkg_manager"`
	SystemdState        SystemdState        `json:"systemd"`
	ConfigState         ConfigState         `json:"config"`
	PostgresConfigState PostgresConfigState `json:"postgres_config"`
	SecretConfigState   SecretConfigState   `json:"secret_config"`
	SecretSource        SecretSourceState   `json:"secret_source"`
}

type PlanningState struct {
	Recovery Facts     `json:"recovery"`
	Host     HostFacts `json:"host"`
}

type ClusterIdentifier struct {
	MajorVersion     int    `json:"major_version"`
	SystemIdentifier string `json:"system_identifier"`
	ClusterName      string `json:"cluster_name"`
	ServiceUnit      string `json:"service_unit"`
	SocketDirectory  string `json:"socket_directory,omitempty"`
	DataDirectory    string `json:"data_directory,omitempty"`
	Port             int    `json:"port"`
	ClusterUser      string `json:"cluster_user"`
}

type ExpectedSetting struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type PostgresPostcondition struct {
	ConfigPath string            `json:"config_path"`
	Stanza     string            `json:"stanza"`
	Settings   []ExpectedSetting `json:"settings"`
}

type S3Postcondition struct {
	Bucket            string     `json:"bucket"`
	Region            string     `json:"region"`
	Endpoint          string     `json:"endpoint,omitempty"`
	Prefix            string     `json:"prefix,omitempty"`
	Auth              S3AuthType `json:"auth"`
	KeyFingerprint    string     `json:"key_fingerprint,omitempty"`
	SecretFingerprint string     `json:"secret_fingerprint,omitempty"`
}

type RepositoryPostcondition struct {
	Stanza        string           `json:"stanza"`
	Type          RepositoryType   `json:"type"`
	PosixPath     string           `json:"posix_path,omitempty"`
	S3            *S3Postcondition `json:"s3,omitempty"`
	RetentionFull int              `json:"retention_full"`
	RetentionDiff int              `json:"retention_diff"`
}

type SchedulePostcondition struct {
	Stanza         string `json:"stanza"`
	FullOnCalendar string `json:"full_on_calendar"`
	DiffOnCalendar string `json:"diff_on_calendar"`
}

type PlannedChanges struct {
	TargetCluster           ClusterIdentifier        `json:"target_cluster"`
	RequiresRestart         bool                     `json:"requires_restart"`
	RequiresReload          bool                     `json:"requires_reload"`
	Operations              []Operation              `json:"operations"`
	PostgresPostcondition   *PostgresPostcondition   `json:"postgres_postcondition,omitempty"`
	RepositoryPostcondition *RepositoryPostcondition `json:"repository_postcondition,omitempty"`
	SchedulePostcondition   *SchedulePostcondition   `json:"schedule_postcondition,omitempty"`
}

type PlanDocument struct {
	SchemaVersion           int                      `json:"schema_version"`
	ToolVersion             string                   `json:"tool_version"`
	GeneratedAt             time.Time                `json:"generated_at"`
	TargetCluster           ClusterIdentifier        `json:"target_cluster"`
	CurrentStatus           RecoveryStatus           `json:"current_status"`
	RequiresRestart         bool                     `json:"requires_restart"`
	RequiresReload          bool                     `json:"requires_reload"`
	Operations              []Operation              `json:"operations"`
	PostgresPostcondition   *PostgresPostcondition   `json:"postgres_postcondition"`
	RepositoryPostcondition *RepositoryPostcondition `json:"repository_postcondition"`
	SchedulePostcondition   *SchedulePostcondition   `json:"schedule_postcondition"`
}
