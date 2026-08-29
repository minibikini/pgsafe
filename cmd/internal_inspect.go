package cmd

import (
	"encoding/json"
	"os"

	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/postgres"
	"github.com/spf13/cobra"
)

var (
	internalSocketDir string
	internalPort      int
	internalConnStr   string
)

var internalInspectCmd = &cobra.Command{
	Use:    "__inspect-postgres",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		runner := exec.Runner{}
		inspector := &postgres.Inspector{
			Runner:          runner,
			Connector:       postgres.DefaultConnector,
			TargetSocketDir: internalSocketDir,
			TargetPort:      internalPort,
			TargetConnStr:   internalConnStr,
		}

		pgFacts, walFacts, err := inspector.Inspect(cmd.Context())
		if err != nil {
			return err
		}

		result := postgres.InspectResult{
			Postgres: pgFacts,
			WAL:      walFacts,
		}

		return json.NewEncoder(os.Stdout).Encode(result)
	},
}

func init() {
	internalInspectCmd.Flags().StringVar(&internalSocketDir, "socket", "", "Target socket directory")
	internalInspectCmd.Flags().IntVar(&internalPort, "port", 0, "Target socket port")
	internalInspectCmd.Flags().StringVar(&internalConnStr, "conn-str", "", "Target connection string")
	rootCmd.AddCommand(internalInspectCmd)
}
