package cmd

import (
	"github.com/minibikini/pgsafe/internal/backup"
	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/output"
	"github.com/spf13/cobra"
)

var (
	backupJSON   bool
	backupType   string
	backupStanza string
)

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Take an on-demand PostgreSQL backup",
	RunE: func(cmd *cobra.Command, args []string) error {
		runner := exec.Runner{}
		manager := backup.NewManager(runner, version)

		opts := backup.BackupOptions{
			Type:   backupType,
			Stanza: backupStanza,
		}

		report, err := manager.CreateBackup(cmd.Context(), opts)

		if backupJSON {
			_ = output.RenderBackupJSON(cmd.OutOrStdout(), report)
		} else {
			_ = output.RenderBackup(cmd.OutOrStdout(), report)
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

		return nil
	},
}

func init() {
	backupCmd.Flags().BoolVar(&backupJSON, "json", false, "Output backup report in structured JSON format")
	backupCmd.Flags().StringVarP(&backupType, "type", "t", "", "Backup type ('full', 'diff', 'incr')")
	backupCmd.Flags().StringVarP(&backupStanza, "stanza", "s", "", "pgBackRest stanza name")

	rootCmd.AddCommand(backupCmd)
}
