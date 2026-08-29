package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show PostgreSQL recovery status",
	RunE: func(cmd *cobra.Command, args []string) error {
		if jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
				"schema_version": 1,
				"status":         "unknown",
			})
		}

		fmt.Fprintln(cmd.OutOrStdout(), "RECOVERY: UNKNOWN")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(statusCmd)
}
