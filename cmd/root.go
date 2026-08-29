package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var version = "dev"
var jsonOutput bool

type ExitCodeError struct {
	Code int
}

func (e ExitCodeError) Error() string {
	return fmt.Sprintf("exit code %d", e.Code)
}

var rootCmd = &cobra.Command{
	Use:           "pgsafe",
	Short:         "Safe PostgreSQL recovery tooling for humans and agents",
	SilenceUsage:  true,
	SilenceErrors: true,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		var exitErr ExitCodeError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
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
