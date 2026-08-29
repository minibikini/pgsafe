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

	// 1. Inspect managed config file
	if info, err := os.Stat(managedConfPath); err == nil && !info.IsDir() {
		facts.ConfigState.ManagedFileExists = true
		facts.ConfigState.Permissions = fmt.Sprintf("%04o", info.Mode().Perm())

		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			if u, err := user.LookupId(strconv.Itoa(int(stat.Uid))); err == nil {
				facts.ConfigState.Owner = u.Username
			}
			if g, err := user.LookupGroupId(strconv.Itoa(int(stat.Gid))); err == nil {
				facts.ConfigState.Group = g.Name
			}
		}

		if content, err := os.ReadFile(managedConfPath); err == nil {
			facts.ConfigState.ManagedContent = string(content)
			facts.ConfigState.ManagedHash = hashString(string(content))
			facts.ConfigState.EffectiveConfig = parseSimpleINI(string(content))
		} else {
			facts.ConfigState.InspectionError = fmt.Sprintf("cannot read managed config: %v", err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		facts.ConfigState.InspectionError = fmt.Sprintf("cannot stat managed config: %v", err)
	}

	// 2. Inspect systemd services and timers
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
		}
	}

	if state.Exists && runner != nil {
		res, err := runner.Run(ctx, "systemctl", "is-active", unitName)
		if err == nil && strings.TrimSpace(string(res.Stdout)) == "active" {
			state.Active = true
		}

		res, err = runner.Run(ctx, "systemctl", "is-enabled", unitName)
		if err == nil && strings.TrimSpace(string(res.Stdout)) == "enabled" {
			state.Enabled = true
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
