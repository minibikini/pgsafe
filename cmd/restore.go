package cmd

import (

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/output"
	"github.com/minibikini/pgsafe/internal/restore"
	"github.com/spf13/cobra"
)

var (
	restoreJSON   bool
	restoreStanza string
	restoreBackup string
	restoreTarget string
	restorePort   int
)

var restoreCmd = &cobra.Command{
	Use:   "restore",
	Short: "Safely restore a PostgreSQL backup into a separate target directory",
	RunE: func(cmd *cobra.Command, args []string) error {
		runner := exec.Runner{}
		manager := restore.NewManager(runner, version)

		opts := restore.RestoreOptions{
			TargetPath:  restoreTarget,
			BackupLabel: restoreBackup,
			Stanza:      restoreStanza,
			Port:        restorePort,
		}

		report, err := manager.RunRestore(cmd.Context(), opts)

		if restoreJSON {
			_ = output.RenderRestoreJSON(cmd.OutOrStdout(), report)
		} else {
			_ = output.RenderRestore(cmd.OutOrStdout(), report)
		}

		if err != nil {
			if report.Error != nil {
				if report.Error.Code == domain.ErrCodeDiscoveryFailed || report.Error.Code == domain.ErrCodeClusterAmbiguous {
					return ExitCodeError{Code: 3}
				}
			}
			return ExitCodeError{Code: 2}
		}

		return nil
	},
}

func init() {
	restoreCmd.Flags().BoolVar(&restoreJSON, "json", false, "Output restore report in structured JSON format")
	restoreCmd.Flags().StringVar(&restoreTarget, "target", "", "Target directory for restored cluster")
	restoreCmd.Flags().StringVarP(&restoreBackup, "backup", "b", "", "Specific backup label to restore (default latest)")
	restoreCmd.Flags().StringVarP(&restoreStanza, "stanza", "s", "", "pgBackRest stanza name")
	restoreCmd.Flags().IntVarP(&restorePort, "port", "p", 0, "Specific port for isolated verification cluster (default auto-select)")

	rootCmd.AddCommand(restoreCmd)
}
