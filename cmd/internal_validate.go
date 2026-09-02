package cmd

import (
	"encoding/json"
	"os"

	"github.com/minibikini/pgsafe/internal/postgres"
	"github.com/spf13/cobra"
)

var (
	internalValidateSocketDir string
	internalValidatePort      int
)

var internalValidateCmd = &cobra.Command{
	Use:    "__validate-file-settings",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		entries, err := postgres.FetchFileSettings(cmd.Context(), internalValidateSocketDir, internalValidatePort)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(entries)
	},
}

func init() {
	internalValidateCmd.Flags().StringVar(&internalValidateSocketDir, "socket", "", "Target socket directory")
	internalValidateCmd.Flags().IntVar(&internalValidatePort, "port", 0, "Target socket port")
	rootCmd.AddCommand(internalValidateCmd)
}
