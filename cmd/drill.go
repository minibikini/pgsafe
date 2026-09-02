package cmd

import (
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/drill"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/output"
	"github.com/spf13/cobra"
)

var (
	drillJSON      bool
	drillStanza    string
	drillPort      int
	drillStatePath string
)

var drillCmd = &cobra.Command{
	Use:   "drill",
	Short: "Run an isolated disaster recovery simulation and verify recoverability",
	RunE: func(cmd *cobra.Command, args []string) error {
		runner := exec.Runner{}
		manager := drill.NewManager(runner, version)

		opts := drill.DrillOptions{
			Stanza:    drillStanza,
			Port:      drillPort,
			StatePath: drillStatePath,
		}

		report, err := manager.RunDrill(cmd.Context(), opts)

		if drillJSON {
			_ = output.RenderDrillJSON(cmd.OutOrStdout(), report)
		} else {
			_ = output.RenderDrill(cmd.OutOrStdout(), report)
		}

		if err != nil {
			if report.Error != nil {
				if report.Error.Code == domain.ErrCodeDiscoveryFailed || report.Error.Code == domain.ErrCodeClusterAmbiguous {
					return ExitCodeError{Code: 3}
				}
			}
			return ExitCodeError{Code: 2}
		}

		if report.RecoveryStatus == domain.RecoveryDegraded {
			return ExitCodeError{Code: 1}
		}
		if report.RecoveryStatus == domain.RecoveryUnsafe {
			return ExitCodeError{Code: 2}
		}

		return nil
	},
}

func init() {
	drillCmd.Flags().BoolVar(&drillJSON, "json", false, "Output recovery drill report in structured JSON format")
	drillCmd.Flags().StringVarP(&drillStanza, "stanza", "s", "", "pgBackRest stanza name")
	drillCmd.Flags().IntVarP(&drillPort, "port", "p", 0, "Specific port for isolated drill cluster (default auto-select)")
	drillCmd.Flags().StringVar(&drillStatePath, "state-path", "", "Custom path for drill state file")

	rootCmd.AddCommand(drillCmd)
}
