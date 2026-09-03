package cmd

import (
	"bytes"
	"testing"
)

func TestBackupCmd_UnknownFlag(t *testing.T) {
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"backup", "--invalid-flag"})

	err := rootCmd.Execute()
	if err == nil {
		t.Fatalf("expected error on unknown flag")
	}
}
