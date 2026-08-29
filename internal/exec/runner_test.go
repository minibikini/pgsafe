package exec_test

import (
	"context"
	"testing"

	"github.com/minibikini/pgsafe/internal/exec"
)

func TestRunner_LookPath(t *testing.T) {
	runner := exec.Runner{}

	path, err := runner.LookPath("go")
	if err != nil || path == "" {
		t.Fatalf("expected to find go executable, got path=%q, err=%v", path, err)
	}

	_, err = runner.LookPath("non_existent_binary_xyz_12345")
	if err == nil {
		t.Fatalf("expected error for non existent binary")
	}
}

func TestRunner_Run_NotFound(t *testing.T) {
	runner := exec.Runner{}

	res, err := runner.Run(context.Background(), "non_existent_binary_xyz_12345")
	if err == nil {
		t.Fatalf("expected error for non existent binary")
	}
	if res.ExitCode != 127 {
		t.Fatalf("expected exit code 127 for not found binary, got %d", res.ExitCode)
	}
	if len(res.Stderr) == 0 {
		t.Fatalf("expected non-empty stderr on error")
	}
}

func TestRunner_Run_Success(t *testing.T) {
	runner := exec.Runner{}

	res, err := runner.Run(context.Background(), "echo", "hello")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", res.ExitCode)
	}
	if string(res.Stdout) != "hello\n" {
		t.Fatalf("unexpected stdout: %q", string(res.Stdout))
	}
}
