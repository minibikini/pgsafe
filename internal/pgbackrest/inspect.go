package pgbackrest

import (
	"context"
	"encoding/json"
	"fmt"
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
	ID       int         `json:"id"`
	SystemID json.Number `json:"system-id"`
	Version  any         `json:"version"`
}

type BackupInfo struct {
	Label      string             `json:"label"`
	Type       string             `json:"type"`
	Timestamp  BackupTimestamp    `json:"timestamp"`
	LSN        *BackupLSN         `json:"lsn,omitempty"`
	Info       *BackupDataInfo    `json:"info,omitempty"`
	Tablespace []TablespaceInfo   `json:"tablespace,omitempty"`
	Database   BackupDatabaseInfo `json:"database"`
}

type BackupDatabaseInfo struct {
	ID      int `json:"id"`
	RepoKey int `json:"repo-key,omitempty"`
}

type TablespaceInfo struct {
	Name        string `json:"name"`
	Destination string `json:"destination"`
	OID         int    `json:"oid,omitempty"`
}

type BackupLSN struct {
	Start string `json:"start"`
	Stop  string `json:"stop"`
}

type BackupDataInfo struct {
	Size  int64 `json:"size"`
	Delta int64 `json:"delta"`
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
		Installed:   false,
		Configured:  false,
		MatchStatus: domain.StanzaMatchNone,
		Backups:     []domain.BackupFacts{},
	}

	if i.Runner == nil {
		i.Runner = exec.Runner{}
	}

	// 1. Check if pgbackrest is installed via LookPath
	path, err := i.Runner.LookPath("pgbackrest")
	if err != nil || path == "" {
		facts.Installed = false
		return facts, nil
	}

	facts.Installed = true

	// 2. Fetch version
	verRes, err := i.Runner.Run(ctx, "pgbackrest", "version")
	if err != nil {
		facts.InspectionError = fmt.Sprintf("failed to execute pgbackrest: %v", err)
		return facts, nil
	}
	facts.Version = parsePgBackRestVersion(string(verRes.Stdout))

	targetStanza := extractStanzaFromCommand(wal.ArchiveCommand)

	// 3. Fetch pgbackrest info in JSON format
	var infoRes exec.CommandResult
	if targetStanza != "" {
		infoRes, _ = i.Runner.Run(ctx, "pgbackrest", "--output=json", "--stanza="+targetStanza, "info")
	}
	if len(infoRes.Stdout) == 0 || infoRes.ExitCode != 0 {
		infoRes, _ = i.Runner.Run(ctx, "pgbackrest", "--output=json", "info")
	}

	if len(infoRes.Stdout) == 0 {
		if infoRes.ExitCode != 0 {
			errStr := strings.TrimSpace(string(infoRes.Stderr))
			if strings.Contains(strings.ToLower(errStr), "permission denied") {
				facts.InspectionError = fmt.Sprintf("permission denied executing pgbackrest: %s", errStr)
				return facts, nil
			}
			if strings.Contains(strings.ToLower(errStr), "repo") || strings.Contains(strings.ToLower(errStr), "storage") {
				facts.Configured = false
				facts.MatchStatus = domain.StanzaMatchNone
				repoOK := false
				facts.RepositoryOK = &repoOK
				facts.InspectionError = fmt.Sprintf("pgbackrest repository error: %s", errStr)
				return facts, nil
			}
			facts.InspectionError = fmt.Sprintf("pgbackrest info failed (exit code %d): %s", infoRes.ExitCode, errStr)
		}
		return facts, nil
	}

	var stanzas []StanzaInfo
	if err := json.Unmarshal(infoRes.Stdout, &stanzas); err != nil {
		facts.InspectionError = fmt.Sprintf("failed to parse pgbackrest JSON: %v", err)
		return facts, nil
	}

	if len(stanzas) == 0 {
		facts.MatchStatus = domain.StanzaMatchMissing
		return facts, nil
	}

	// 4. Exact stanza matching rules:
	// Invariant: Stanza is NEVER matched without verified system_identifier matching!
	if pg.SystemIdentifier == "" {
		facts.Configured = false
		facts.MatchStatus = domain.StanzaMatchNone
		return facts, nil
	}

	var matchedStanza *StanzaInfo

	if targetStanza != "" {
		// Rule A: targetStanza known + systemID known
		var foundByName *StanzaInfo
		for idx, s := range stanzas {
			if s.Name == targetStanza {
				foundByName = &stanzas[idx]
				break
			}
		}

		if foundByName == nil {
			facts.MatchStatus = domain.StanzaMatchMissing
			return facts, nil
		}

		// Check system-id of the found stanza
		hasMatchingID := false
		for _, db := range foundByName.DB {
			if db.SystemID.String() == pg.SystemIdentifier {
				hasMatchingID = true
				break
			}
		}

		if !hasMatchingID {
			facts.MatchStatus = domain.StanzaMatchMismatch
			return facts, nil
		}

		matchedStanza = foundByName
		facts.MatchStatus = domain.StanzaMatchMatched
		facts.SystemIdentifier = pg.SystemIdentifier

	} else {
		// Rule B: targetStanza unknown + systemID known
		var matchingStanzas []*StanzaInfo
		for idx, s := range stanzas {
			for _, db := range s.DB {
				if db.SystemID.String() == pg.SystemIdentifier {
					matchingStanzas = append(matchingStanzas, &stanzas[idx])
					break
				}
			}
		}

		if len(matchingStanzas) == 0 {
			facts.MatchStatus = domain.StanzaMatchMismatch
			return facts, nil
		}
		if len(matchingStanzas) > 1 {
			facts.MatchStatus = domain.StanzaMatchAmbiguous
			return facts, nil
		}

		matchedStanza = matchingStanzas[0]
		facts.MatchStatus = domain.StanzaMatchMatched
		facts.SystemIdentifier = pg.SystemIdentifier
	}

	if matchedStanza == nil {
		facts.Configured = false
		return facts, nil
	}

	facts.Configured = true
	facts.Stanza = matchedStanza.Name

	repoOK := (matchedStanza.Status.Code == 0)
	facts.RepositoryOK = &repoOK

	var backups []domain.BackupFacts
	for _, b := range matchedStanza.Backup {
		bf := domain.BackupFacts{
			Label:     b.Label,
			Type:      b.Type,
			StartedAt: time.Unix(b.Timestamp.Start, 0).UTC(),
			StoppedAt: time.Unix(b.Timestamp.Stop, 0).UTC(),
		}
		if b.LSN != nil {
			bf.LSNStart = b.LSN.Start
			bf.LSNStop = b.LSN.Stop
		}
		if b.Info != nil {
			bf.SizeBytes = b.Info.Size
		}
		backups = append(backups, bf)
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
