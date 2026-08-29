package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var jsonOutput bool

var rootCmd = &cobra.Command{
	Use:           "pgsafe",
	Short:         "Safe PostgreSQL recovery tooling for humans and agents",
	SilenceUsage:  true,
	SilenceErrors: true,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
}

func init() {
	rootCmd.PersistentFlags().BoolVar(
		&jsonOutput,
		"json",
		false,
		"output machine-readable JSON",
	)
}
