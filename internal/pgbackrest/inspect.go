package pgbackrest

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
)

var stanzaRegex = regexp.MustCompile(`--stanza[=\s]+([^\s]+)`)

type StanzaInfo struct {
	Name   string       `json:"name"`
	Status StanzaStatus `json:"status"`
	DB     []DBInfo     `json:"db"`
	Backup []BackupInfo `json:"backup"`
}

type StanzaStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type DBInfo struct {
	ID       int    `json:"id"`
	SystemID int64  `json:"system-id"`
	Version  string `json:"version"`
}

type BackupInfo struct {
	Label     string          `json:"label"`
	Type      string          `json:"type"`
	Timestamp BackupTimestamp `json:"timestamp"`
}

type BackupTimestamp struct {
	Start int64 `json:"start"`
	Stop  int64 `json:"stop"`
}

type Inspector struct {
	Runner exec.CommandRunner
}

func NewInspector(runner exec.CommandRunner) *Inspector {
	return &Inspector{Runner: runner}
}

func (i *Inspector) Inspect(ctx context.Context, pg domain.PostgresFacts, wal domain.WALFacts) (domain.PgBackRestFacts, error) {
	facts := domain.PgBackRestFacts{
		Installed:  false,
		Configured: false,
		Backups:    []domain.BackupFacts{},
	}

	if i.Runner == nil {
		i.Runner = exec.Runner{}
	}

	// 1. Check if pgbackrest is installed
	res, err := i.Runner.Run(ctx, "pgbackrest", "version")
	if err != nil && res.ExitCode != 0 && len(res.Stdout) == 0 {
		return facts, nil
	}

	facts.Installed = true
	facts.Version = parsePgBackRestVersion(string(res.Stdout))

	// Determine expected stanza name from postgres WAL archive command if available
	targetStanza := extractStanzaFromCommand(wal.ArchiveCommand)

	// 2. Fetch pgbackrest info in JSON format
	var infoRes exec.CommandResult
	if targetStanza != "" {
		infoRes, _ = i.Runner.Run(ctx, "pgbackrest", "--output=json", "--stanza="+targetStanza, "info")
	}
	if len(infoRes.Stdout) == 0 || infoRes.ExitCode != 0 {
		// Fallback to querying all stanzas
		infoRes, _ = i.Runner.Run(ctx, "pgbackrest", "--output=json", "info")
	}

	if len(infoRes.Stdout) == 0 {
		// pgbackrest installed, but info failed / returned nothing
		if infoRes.ExitCode != 0 {
			errStr := string(infoRes.Stderr)
			if strings.Contains(strings.ToLower(errStr), "repo") || strings.Contains(strings.ToLower(errStr), "storage") {
				facts.Configured = true
				if targetStanza != "" {
					facts.Stanza = targetStanza
				}
				repoOK := false
				facts.RepositoryOK = &repoOK
			}
		}
		return facts, nil
	}

	var stanzas []StanzaInfo
	if err := json.Unmarshal(infoRes.Stdout, &stanzas); err != nil {
		return facts, nil
	}

	if len(stanzas) == 0 {
		return facts, nil
	}

	// Find the best matching stanza
	selectedStanza := stanzas[0]
	if targetStanza != "" {
		found := false
		for _, s := range stanzas {
			if s.Name == targetStanza {
				selectedStanza = s
				found = true
				break
			}
		}
		if !found {
			// Expected stanza not in pgbackrest info
			facts.Configured = false
			return facts, nil
		}
	}

	facts.Configured = true
	facts.Stanza = selectedStanza.Name

	repoOK := (selectedStanza.Status.Code == 0)
	facts.RepositoryOK = &repoOK

	var backups []domain.BackupFacts
	for _, b := range selectedStanza.Backup {
		backups = append(backups, domain.BackupFacts{
			Label:     b.Label,
			Type:      b.Type,
			StartedAt: time.Unix(b.Timestamp.Start, 0).UTC(),
			StoppedAt: time.Unix(b.Timestamp.Stop, 0).UTC(),
		})
	}
	facts.Backups = backups

	return facts, nil
}

func parsePgBackRestVersion(raw string) string {
	raw = strings.TrimSpace(raw)
	parts := strings.Fields(raw)
	if len(parts) >= 2 && strings.EqualFold(parts[0], "pgbackrest") {
		return parts[1]
	}
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return raw
}

func extractStanzaFromCommand(cmd string) string {
	if cmd == "" {
		return ""
	}
	matches := stanzaRegex.FindStringSubmatch(cmd)
	if len(matches) > 1 {
		return strings.Trim(matches[1], "'\"")
	}
	return ""
}
