package cmd

import (
	"fmt"
	"os"

	"github.com/minibikini/pgsafe/internal/discovery"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/health"
	"github.com/minibikini/pgsafe/internal/output"
	"github.com/spf13/cobra"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show PostgreSQL recovery status",
	RunE: func(cmd *cobra.Command, args []string) error {
		runner := exec.Runner{}
		discoverer := discovery.NewDiscoverer(runner)
		evaluator := health.DefaultEvaluator{ToolVersion: version}

		facts, err := discoverer.Discover(cmd.Context())
		if err != nil {
			if jsonOutput {
				_ = output.RenderErrorJSON(cmd.OutOrStdout(), err)
			}
			fmt.Fprintf(os.Stderr, "pgsafe error: %v\n", err)
			return ExitCodeError{Code: 3}
		}

		report := evaluator.Evaluate(facts)

		if jsonOutput {
			if err := output.RenderJSON(cmd.OutOrStdout(), report); err != nil {
				fmt.Fprintf(os.Stderr, "error rendering JSON: %v\n", err)
				return ExitCodeError{Code: 3}
			}
		} else {
			if err := output.RenderStatus(cmd.OutOrStdout(), report); err != nil {
				fmt.Fprintf(os.Stderr, "error rendering status: %v\n", err)
				return ExitCodeError{Code: 3}
			}
		}

		switch report.Status {
		case domain.RecoverySafe:
			return nil
		case domain.RecoveryDegraded:
			return ExitCodeError{Code: 1}
		case domain.RecoveryUnsafe:
			return ExitCodeError{Code: 2}
		default:
			return ExitCodeError{Code: 3}
		}
	},
}

func init() {
	rootCmd.AddCommand(statusCmd)
}
