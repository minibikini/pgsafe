package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/minibikini/pgsafe/internal/executor"
)

func RenderApplyJSON(w io.Writer, report executor.ApplyReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func RenderApply(w io.Writer, report executor.ApplyReport) error {
	var sb strings.Builder

	fmt.Fprintf(&sb, "pgsafe apply\n")
	if report.PlanID != "" {
		fmt.Fprintf(&sb, "Plan ID: %s\n", report.PlanID)
	}
	fmt.Fprintf(&sb, "Status: %s\n\n", strings.ToUpper(string(report.Status)))

	if len(report.Operations) > 0 {
		sb.WriteString("Operations:\n")
		for _, op := range report.Operations {
			sym := "✓"
			switch op.Status {
			case executor.OpStatusFailed:
				sym = "✗"
			case executor.OpStatusNotRun:
				sym = "•"
			case executor.OpStatusAlreadySatisfied:
				sym = "≡"
			}
			fmt.Fprintf(&sb, "  %s %s (%s)\n", sym, op.ID, op.Status)
			if op.Error != nil {
				fmt.Fprintf(&sb, "    Error: %s\n", op.Error.Message)
				if op.Error.Detail != "" {
					fmt.Fprintf(&sb, "    Detail: %s\n", op.Error.Detail)
				}
			}
		}
		sb.WriteString("\n")
	}

	fmt.Fprintf(&sb, "Configuration: %s\n", strings.ToUpper(report.ConfigurationStatus))
	fmt.Fprintf(&sb, "Recovery: %s\n", strings.ToUpper(string(report.RecoveryStatus)))

	if report.Error != nil {
		fmt.Fprintf(&sb, "\nApply Error [%s]: %s\n", report.Error.Code, report.Error.Message)
		if report.Error.Detail != "" {
			fmt.Fprintf(&sb, "Detail:\n%s\n", report.Error.Detail)
		}
	}

	_, err := io.WriteString(w, sb.String())
	return err
}
