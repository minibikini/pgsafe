package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestDrillCmd_StatePathFlag_DoesNotExist(t *testing.T) {
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"drill", "--state-path=/tmp/test.json"})

	err := rootCmd.Execute()
	if err == nil {
		t.Fatalf("expected error when passing non-existent --state-path flag")
	}
	if !strings.Contains(err.Error(), "unknown flag: --state-path") {
		t.Errorf("expected unknown flag error for --state-path, got: %v", err)
	}
}
