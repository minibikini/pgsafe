package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Diagnose PostgreSQL recoverability",
	RunE: func(cmd *cobra.Command, args []string) error {
		if jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
				"schema_version": 1,
				"status":         "unknown",
				"checks":         []any{},
			})
		}

		fmt.Fprintln(cmd.OutOrStdout(), "PostgreSQL recovery diagnosis")
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintln(cmd.OutOrStdout(), "RECOVERY: UNKNOWN")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(doctorCmd)
}
