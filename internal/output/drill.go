package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/minibikini/pgsafe/internal/drill"
)

func RenderDrillJSON(w io.Writer, report drill.DrillReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func RenderDrill(w io.Writer, report drill.DrillReport) error {
	var sb strings.Builder

	fmt.Fprintf(&sb, "pgsafe recovery drill\n")
	fmt.Fprintf(&sb, "Stanza: %s\n", report.Stanza)
	fmt.Fprintf(&sb, "Status: %s\n\n", strings.ToUpper(report.Status))

	if report.Status == "success" {
		fmt.Fprintf(&sb, "✓ Disaster Recovery Simulation Passed\n")
		if report.LatestBackupLabel != "" {
			fmt.Fprintf(&sb, "  Restored from:      %s\n", report.LatestBackupLabel)
		}
		if report.VerifiedSystemIdentifier != "" {
			fmt.Fprintf(&sb, "  System Identifier:  %s (verified)\n", report.VerifiedSystemIdentifier)
		}
		if report.DatabaseCount > 0 {
			fmt.Fprintf(&sb, "  Databases Online:   %d\n", report.DatabaseCount)
		}
		fmt.Fprintf(&sb, "  Measured RTO:       %ds\n", report.RTOSeconds)
		fmt.Fprintf(&sb, "\nRecovery Status:      %s\n", strings.ToUpper(string(report.RecoveryStatus)))
	} else if report.Error != nil {
		fmt.Fprintf(&sb, "✗ Recovery drill failed [%s]: %s\n", report.Error.Code, report.Error.Message)
		if report.Error.Detail != "" {
			fmt.Fprintf(&sb, "Detail:\n%s\n", report.Error.Detail)
		}
	}

	_, err := io.WriteString(w, sb.String())
	return err
}
