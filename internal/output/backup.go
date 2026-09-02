package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/minibikini/pgsafe/internal/backup"
)

func RenderBackupJSON(w io.Writer, report backup.BackupReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func RenderBackup(w io.Writer, report backup.BackupReport) error {
	var sb strings.Builder

	fmt.Fprintf(&sb, "pgsafe backup\n")
	fmt.Fprintf(&sb, "Stanza: %s\n", report.Stanza)
	fmt.Fprintf(&sb, "Type:   %s\n", strings.ToUpper(report.BackupType))
	fmt.Fprintf(&sb, "Status: %s\n\n", strings.ToUpper(report.Status))

	if report.Status == "success" {
		if report.Label != "" {
			fmt.Fprintf(&sb, "✓ Backup created: %s\n", report.Label)
		}
		if report.LSNStart != "" && report.LSNStop != "" {
			fmt.Fprintf(&sb, "  LSN range:      %s → %s\n", report.LSNStart, report.LSNStop)
		}
		if report.SizeBytes > 0 {
			fmt.Fprintf(&sb, "  Size:           %.2f MB\n", float64(report.SizeBytes)/(1024*1024))
		}
		fmt.Fprintf(&sb, "  Duration:       %.2fs\n", report.DurationSeconds)
		fmt.Fprintf(&sb, "\nRecovery Status:  %s\n", strings.ToUpper(string(report.RecoveryStatus)))
	} else if report.Error != nil {
		fmt.Fprintf(&sb, "✗ Backup failed [%s]: %s\n", report.Error.Code, report.Error.Message)
		if report.Error.Detail != "" {
			fmt.Fprintf(&sb, "Detail:\n%s\n", report.Error.Detail)
		}
	}

	_, err := io.WriteString(w, sb.String())
	return err
}
