package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/minibikini/pgsafe/internal/restore"
)

func RenderRestoreJSON(w io.Writer, report restore.RestoreReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func RenderRestore(w io.Writer, report restore.RestoreReport) error {
	var sb strings.Builder

	fmt.Fprintf(&sb, "pgsafe restore\n")
	fmt.Fprintf(&sb, "Stanza: %s\n", report.Stanza)
	fmt.Fprintf(&sb, "Status: %s\n\n", strings.ToUpper(report.Status))

	if report.Status == "success" {
		fmt.Fprintf(&sb, "✓ PostgreSQL Cluster Restored and Verified\n")
		if report.BackupLabel != "" {
			fmt.Fprintf(&sb, "  Restored from:      %s\n", report.BackupLabel)
		}
		if report.TargetPath != "" {
			fmt.Fprintf(&sb, "  Target Directory:   %s\n", report.TargetPath)
		}
		if report.VerifiedSystemIdentifier != "" {
			fmt.Fprintf(&sb, "  System Identifier:  %s (verified)\n", report.VerifiedSystemIdentifier)
		}
		if report.DatabaseCount > 0 {
			fmt.Fprintf(&sb, "  Databases Online:   %d\n", report.DatabaseCount)
		}
		fmt.Fprintf(&sb, "  Duration:           %ds\n", report.DurationSeconds)
	} else if report.Error != nil {
		fmt.Fprintf(&sb, "✗ Restore failed [%s]: %s\n", report.Error.Code, report.Error.Message)
		if report.Error.Detail != "" {
			fmt.Fprintf(&sb, "Detail:\n%s\n", report.Error.Detail)
		}
	}

	_, err := io.WriteString(w, sb.String())
	return err
}
