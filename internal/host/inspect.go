package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
)

type Inspector struct {
	Runner exec.CommandRunner
}

func NewInspector(runner exec.CommandRunner) *Inspector {
	return &Inspector{Runner: runner}
}

func (h *Inspector) Inspect(ctx context.Context, managedConfPath string) (domain.HostFacts, error) {
	facts := domain.HostFacts{
		OSFamily:   detectOSFamily(),
		PkgManager: "apt",
	}

	if managedConfPath == "" {
		managedConfPath = domain.ManagedConfFilePath
	}
	facts.ConfigState.ManagedFilePath = managedConfPath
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

	// 2. Inspect managed secrets file (/etc/pgbackrest/conf.d/pgsafe-secrets.conf)
	if exists, content, hash, owner, group, perms, err := inspectFile(domain.ManagedSecretsFilePath); exists {
		facts.SecretConfigState.Exists = true
		facts.SecretConfigState.Hash = hash
		facts.SecretConfigState.Owner = owner
		facts.SecretConfigState.Group = group
		facts.SecretConfigState.Permissions = perms
		facts.SecretConfigState.ParsedConfig = parseSimpleINI(content)
		if err != nil {
			facts.SecretConfigState.InspectionError = err.Error()
		}
	} else if err != nil {
		facts.SecretConfigState.InspectionError = err.Error()
	}

	// 3. Inspect systemd services and timers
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
		if content, err := os.ReadFile(p); err == nil {
			state.Exists = true
			state.Content = string(content)
			state.Hash = hashString(string(content))
			break
		} else if !os.IsNotExist(err) {
			state.InspectionError = fmt.Sprintf("error reading unit %s: %v", p, err)
			return state
		}
	}

	if state.Exists && runner != nil {
		// Check is-active
		res, err := runner.Run(ctx, "systemctl", "is-active", unitName)
		outActive := strings.TrimSpace(string(res.Stdout))
		switch outActive {
		case "active":
			state.Active = true
		case "inactive", "failed", "deactivating", "unknown":
			state.Active = false
		default:
			state.InspectionError = fmt.Sprintf("unexpected systemctl is-active %s output %q (err: %v)", unitName, outActive, err)
			return state
		}

		// Check is-enabled
		res, err = runner.Run(ctx, "systemctl", "is-enabled", unitName)
		outEnabled := strings.TrimSpace(string(res.Stdout))
		switch outEnabled {
		case "enabled":
			state.Enabled = true
		case "disabled", "masked", "static", "indirect", "alias", "not-found":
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
