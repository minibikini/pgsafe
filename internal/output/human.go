package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/minibikini/pgsafe/internal/domain"
)

func RenderStatus(w io.Writer, report domain.Report) error {
	facts := report.Facts

	if facts.Postgres.Running && facts.Postgres.Version != "" {
		if _, err := fmt.Fprintf(w, "PostgreSQL %s\n", facts.Postgres.Version); err != nil {
			return err
		}
	} else if facts.Postgres.Running {
		if _, err := fmt.Fprintln(w, "PostgreSQL (running, uninspected)"); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "PostgreSQL (not running)"); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(w, "RECOVERY: %s\n\n", strings.ToUpper(string(report.Status))); err != nil {
		return err
	}

	// WAL archive
	walStatus := "disabled"
	if facts.WAL.ArchiveMode == "on" || facts.WAL.ArchiveMode == "always" {
		if facts.WAL.ArchiveCommand != "" && facts.WAL.ArchiveCommand != "(disabled)" {
			walStatus = "enabled"
		}
	}
	if _, err := fmt.Fprintf(w, "%-26s %s\n", "WAL archive", walStatus); err != nil {
		return err
	}

	if facts.WAL.LastArchivedAt != nil {
		if _, err := fmt.Fprintf(w, "%-26s %s\n", "Last archived WAL activity", facts.WAL.LastArchivedAt.UTC().Format("2006-01-02 15:04:05 MST")); err != nil {
			return err
		}
	}

	// Latest backup
	backupStatus := "none"
	if len(facts.PgBackRest.Backups) > 0 {
		latest := domain.FindLatestBackup(facts.PgBackRest.Backups)
		if latest != nil {
			backupStatus = fmt.Sprintf("%s (%s)", latest.Label, latest.Type)
		}
	}
	if _, err := fmt.Fprintf(w, "%-26s %s\n", "Latest backup", backupStatus); err != nil {
		return err
	}

	// Recovery drill evidence (only display as verified if accepted by health evaluator)
	drillStatus := "never"
	verifiedLabel := "none"
	if facts.Recovery.InspectionError == "" && facts.Recovery.LastDrill != nil && facts.Recovery.LastDrill.Status == "success" {
		ld := facts.Recovery.LastDrill
		isBound := ld.SystemIdentifier != "" && (facts.Postgres.SystemIdentifier == "" || ld.SystemIdentifier == facts.Postgres.SystemIdentifier)
		backupExists := false
		if ld.BackupLabel != "" {
			for _, b := range facts.PgBackRest.Backups {
				if b.Label == ld.BackupLabel {
					backupExists = true
					break
				}
			}
		}
		if isBound && backupExists {
			drillStatus = ld.FinishedAt.UTC().Format("2006-01-02 15:04:05 MST")
			verifiedLabel = ld.BackupLabel
		}
	}
	if _, err := fmt.Fprintf(w, "%-26s %s\n", "Last verified recovery", drillStatus); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "%-26s %s\n", "Verified backup label", verifiedLabel); err != nil {
		return err
	}

	return nil
}

func RenderDoctor(w io.Writer, report domain.Report) error {
	facts := report.Facts

	if facts.Postgres.Running && facts.Postgres.Version != "" {
		if _, err := fmt.Fprintf(w, "PostgreSQL %s\n", facts.Postgres.Version); err != nil {
			return err
		}
		if facts.PgBackRest.Stanza != "" {
			if _, err := fmt.Fprintf(w, "cluster: %s\n", facts.PgBackRest.Stanza); err != nil {
				return err
			}
		}
		if facts.Postgres.DataDirectory != "" {
			if _, err := fmt.Fprintf(w, "data: %s\n", facts.Postgres.DataDirectory); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	} else if facts.Postgres.Running {
		if _, err := fmt.Fprintln(w, "PostgreSQL (running, uninspected)"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "PostgreSQL (not running)"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintf(w, "RECOVERY: %s\n\n", strings.ToUpper(string(report.Status))); err != nil {
		return err
	}

	var failCount int
	for _, check := range report.Checks {
		var symbol string
		switch check.Status {
		case domain.CheckPass:
			symbol = "✓"
		case domain.CheckFail:
			symbol = "✗"
			failCount++
		case domain.CheckWarn:
			symbol = "!"
		case domain.CheckSkip:
			symbol = "-"
		}
		if _, err := fmt.Fprintf(w, "%s %s\n", symbol, check.Summary); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if failCount > 0 {
		plural := "problems"
		if failCount == 1 {
			plural = "problem"
		}
		if _, err := fmt.Fprintf(w, "%d critical recovery %s found.\n", failCount, plural); err != nil {
			return err
		}
	} else if report.Status == domain.RecoveryDegraded {
		if _, err := fmt.Fprintln(w, "Recovery path exists but assurance requirements are degraded."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "Recovery requirements are fully satisfied."); err != nil {
			return err
		}
	}

	return nil
}
