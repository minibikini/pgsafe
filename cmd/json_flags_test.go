package cmd

import (
	"bytes"
	"testing"
)

func TestJSONFlag_GlobalAndLocalPlacement(t *testing.T) {
	commands := []string{"status", "doctor", "plan", "apply", "backup", "drill", "restore"}

	for _, subcmd := range commands {
		t.Run("global placement: pgsafe --json "+subcmd, func(t *testing.T) {
			jsonOutput = false
			rootCmd.SetArgs([]string{"--json", subcmd, "--help"})
			var buf bytes.Buffer
			rootCmd.SetOut(&buf)
			rootCmd.SetErr(&buf)

			_ = rootCmd.Execute()
			if !jsonOutput {
				t.Errorf("expected jsonOutput=true when --json passed before %s", subcmd)
			}
		})

		t.Run("local placement: pgsafe "+subcmd+" --json", func(t *testing.T) {
			jsonOutput = false
			rootCmd.SetArgs([]string{subcmd, "--json", "--help"})
			var buf bytes.Buffer
			rootCmd.SetOut(&buf)
			rootCmd.SetErr(&buf)

			_ = rootCmd.Execute()
			if !jsonOutput {
				t.Errorf("expected jsonOutput=true when --json passed after %s", subcmd)
			}
		})
	}
}
