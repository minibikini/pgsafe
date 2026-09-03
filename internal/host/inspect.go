package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
)

type Inspector struct {
	Runner    exec.CommandRunner
	EnvGetter func(string) string
}

func NewInspector(runner exec.CommandRunner) *Inspector {
	return &Inspector{
		Runner:    runner,
		EnvGetter: os.Getenv,
	}
}

func (h *Inspector) Inspect(ctx context.Context, managedConfPath string, repoCfg domain.RepositoryConfig, pgFacts domain.PostgresFacts) (domain.HostFacts, error) {
	facts := domain.HostFacts{
		OSFamily:   detectOSFamily(),
		PkgManager: "apt",
	}

	if managedConfPath == "" {
		managedConfPath = domain.ManagedConfFilePath
	}
	facts.ConfigState.ManagedFilePath = managedConfPath
	facts.ConfigState.DefaultFilePath = domain.DefaultPgBackRestConfPath
	if exists, _, _, _, _, _, err := inspectFile(domain.DefaultPgBackRestConfPath); err != nil {
		facts.ConfigState.InspectionError = fmt.Sprintf("cannot inspect default pgBackRest config %s: %v", domain.DefaultPgBackRestConfPath, err)
	} else {
		facts.ConfigState.DefaultFileExists = exists
	}
	facts.SecretConfigState.Path = domain.ManagedSecretsFilePath

	// 1. Inspect managed config file (/etc/pgbackrest/conf.d/pgsafe.conf)
	if exists, content, hash, owner, group, perms, err := inspectFile(managedConfPath); exists {
		facts.ConfigState.ManagedFileExists = true
		facts.ConfigState.ManagedContent = content
		facts.ConfigState.ManagedHash = hash
		facts.ConfigState.Owner = owner
		facts.ConfigState.Group = group
		facts.ConfigState.Permissions = perms
		facts.ConfigState.EffectiveConfig = parseSimpleINI(content)
		if err != nil {
			facts.ConfigState.InspectionError = err.Error()
		}
	} else if err != nil {
		facts.ConfigState.InspectionError = err.Error()
	}

	// 2. Inspect managed secrets file metadata & fingerprints (/etc/pgbackrest/conf.d/pgsafe-secrets.conf)
	var existingSecretContent string
	if exists, content, hash, owner, group, perms, err := inspectFile(domain.ManagedSecretsFilePath); exists {
		facts.SecretConfigState.Exists = true
		facts.SecretConfigState.Hash = hash
		facts.SecretConfigState.Owner = owner
		facts.SecretConfigState.Group = group
		facts.SecretConfigState.Permissions = perms
		existingSecretContent = content
		if err != nil {
			facts.SecretConfigState.InspectionError = err.Error()
		}
	} else if err != nil {
		facts.SecretConfigState.InspectionError = err.Error()
	}

	// 3. Inspect PostgreSQL conf.d fragment (/etc/postgresql/<ver>/<cluster>/conf.d/99-pgsafe.conf)
	if pgFacts.ConfigFile != "" {
		confDir := filepath.Dir(pgFacts.ConfigFile)
		confdDir := filepath.Join(confDir, "conf.d")

		if hasActiveIncludeDir(pgFacts.ConfigFile) {
			targetConfPath := filepath.Join(confdDir, "99-pgsafe.conf")
			facts.PostgresConfigState.Path = targetConfPath

			if exists, content, hash, owner, group, perms, err := inspectFile(targetConfPath); exists {
				facts.PostgresConfigState.Exists = true
				facts.PostgresConfigState.Content = content
				facts.PostgresConfigState.Hash = hash
				facts.PostgresConfigState.Owner = owner
				facts.PostgresConfigState.Group = group
				facts.PostgresConfigState.Permissions = perms
				if err != nil {
					facts.PostgresConfigState.InspectionError = err.Error()
				}
			} else if err != nil {
				facts.PostgresConfigState.InspectionError = err.Error()
			}
		}
	}

	// 4. Resolve secret source state in I/O boundary (Never exposes plaintext in domain model)
	envGetter := h.EnvGetter
	if envGetter == nil {
		envGetter = os.Getenv
	}
	facts.SecretSource = resolveSecretSources(envGetter, existingSecretContent, repoCfg)

	// 5. Inspect systemd services and timers
	runner := h.Runner
	if runner == nil {
		runner = exec.Runner{}
	}

	facts.SystemdState.FullService = inspectUnit(ctx, runner, "pgsafe-backup-full.service")
	facts.SystemdState.FullTimer = inspectUnit(ctx, runner, "pgsafe-backup-full.timer")
	facts.SystemdState.DiffService = inspectUnit(ctx, runner, "pgsafe-backup-diff.service")
	facts.SystemdState.DiffTimer = inspectUnit(ctx, runner, "pgsafe-backup-diff.timer")

	return facts, nil
}

func hasActiveIncludeDir(confPath string) bool {
	content, err := os.ReadFile(confPath)
	if err != nil {
		return false
	}

	lines := strings.Split(string(content), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "include_dir") && strings.Contains(line, "conf.d") {
			return true
		}
	}
	return false
}

func resolveSecretSources(envGetter func(string) string, existingContent string, repoCfg domain.RepositoryConfig) domain.SecretSourceState {
	var state domain.SecretSourceState

	if repoCfg.Type != domain.RepoTypeS3 || repoCfg.S3Auth != domain.S3AuthShared {
		state.Available = true
		return state
	}

	if repoCfg.S3KeyEnv == "" || repoCfg.S3SecretEnv == "" {
		// Validation in planner will handle missing flag errors
		state.Available = true
		return state
	}

	existingMap := parseSimpleINI(existingContent)

	keyVal := envGetter(repoCfg.S3KeyEnv)
	if keyVal == "" {
		state.Available = false
		state.UnavailableEnv = repoCfg.S3KeyEnv
		return state
	}
	keyFP := hashString(keyVal)
	keyMatches := existingMap["repo1-s3-key"] != "" && hashString(existingMap["repo1-s3-key"]) == keyFP

	secVal := envGetter(repoCfg.S3SecretEnv)
	if secVal == "" {
		state.Available = false
		state.UnavailableEnv = repoCfg.S3SecretEnv
		return state
	}
	secFP := hashString(secVal)
	secMatches := existingMap["repo1-s3-key-secret"] != "" && hashString(existingMap["repo1-s3-key-secret"]) == secFP

	// Exact canonical content match check in memory (protects against extraneous pgBackRest directives in secret file)
	canonicalContent := fmt.Sprintf("[global]\nrepo1-s3-key=%s\nrepo1-s3-key-secret=%s\n", keyVal, secVal)
	state.ExistingContentMatches = (strings.TrimSpace(existingContent) == strings.TrimSpace(canonicalContent))

	state.Available = true
	state.Bindings = []domain.ResolvedSecretBinding{
		{
			SourceEnv:         repoCfg.S3KeyEnv,
			TargetKey:         "repo1-s3-key",
			SourceFingerprint: keyFP,
			MatchesExisting:   keyMatches,
		},
		{
			SourceEnv:         repoCfg.S3SecretEnv,
			TargetKey:         "repo1-s3-key-secret",
			SourceFingerprint: secFP,
			MatchesExisting:   secMatches,
		},
	}

	return state
}

func inspectFile(path string) (bool, string, string, string, string, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, "", "", "", "", "", nil
		}
		return false, "", "", "", "", "", fmt.Errorf("cannot stat %s: %w", path, err)
	}

	if info.IsDir() {
		return false, "", "", "", "", "", fmt.Errorf("%s is a directory, expected file", path)
	}

	perms := fmt.Sprintf("%04o", info.Mode().Perm())
	var owner, group string
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if u, err := user.LookupId(strconv.Itoa(int(stat.Uid))); err == nil {
			owner = u.Username
		} else {
			return true, "", "", "", "", perms, fmt.Errorf("cannot resolve uid %d: %w", stat.Uid, err)
		}

		if g, err := user.LookupGroupId(strconv.Itoa(int(stat.Gid))); err == nil {
			group = g.Name
		} else {
			return true, "", "", owner, "", perms, fmt.Errorf("cannot resolve gid %d: %w", stat.Gid, err)
		}
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return true, "", "", owner, group, perms, fmt.Errorf("cannot read file %s: %w", path, err)
	}

	hash := hashString(string(content))
	return true, string(content), hash, owner, group, perms, nil
}

func inspectUnit(ctx context.Context, runner exec.CommandRunner, unitName string) domain.UnitState {
	var state domain.UnitState
	paths := []string{
		"/etc/systemd/system/" + unitName,
		"/lib/systemd/system/" + unitName,
		"/usr/lib/systemd/system/" + unitName,
	}

	for _, p := range paths {
		exists, content, hash, owner, group, perms, err := inspectFile(p)
		if exists && err == nil {
			state.Exists = true
			state.Content = content
			state.Hash = hash
			state.Owner = owner
			state.Group = group
			state.Permissions = perms
			break
		} else if err != nil && !os.IsNotExist(err) {
			state.InspectionError = fmt.Sprintf("error reading unit %s: %v", p, err)
			return state
		}
	}

	if state.Exists && runner != nil {
		// Check is-active
		res, err := runner.Run(ctx, "systemctl", "is-active", unitName)
		outActive := strings.TrimSpace(string(res.Stdout))
		switch outActive {
		case "active", "reloading":
			state.Active = true
		case "inactive", "failed", "activating", "deactivating", "unknown", "maintenance":
			state.Active = false
		default:
			state.InspectionError = fmt.Sprintf("unexpected systemctl is-active %s output %q (err: %v)", unitName, outActive, err)
			return state
		}

		// Check is-enabled
		res, err = runner.Run(ctx, "systemctl", "is-enabled", unitName)
		outEnabled := strings.TrimSpace(string(res.Stdout))
		switch outEnabled {
		case "enabled", "enabled-runtime":
			state.Enabled = true
		case "disabled", "masked", "masked-runtime", "static", "indirect", "alias", "not-found", "generated", "transient":
			state.Enabled = false
		default:
			state.InspectionError = fmt.Sprintf("unexpected systemctl is-enabled %s output %q (err: %v)", unitName, outEnabled, err)
			return state
		}
	}

	return state
}

func detectOSFamily() string {
	content, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "unsupported"
	}

	lines := strings.Split(string(content), "\n")
	osID := ""
	idLike := ""

	for _, l := range lines {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ID=") {
			osID = strings.ToLower(strings.Trim(strings.TrimPrefix(l, "ID="), `"'`))
		}
		if strings.HasPrefix(l, "ID_LIKE=") {
			idLike = strings.ToLower(strings.Trim(strings.TrimPrefix(l, "ID_LIKE="), `"'`))
		}
	}

	if osID == "ubuntu" || strings.Contains(idLike, "ubuntu") {
		return "ubuntu"
	}
	if osID == "debian" || strings.Contains(idLike, "debian") {
		return "debian"
	}

	return "unsupported"
}

func hashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func parseSimpleINI(content string) map[string]string {
	result := make(map[string]string)
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			result[k] = v
		}
	}
	return result
}
