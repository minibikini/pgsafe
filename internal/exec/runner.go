package exec

import (
	"context"
	"os/exec"
)

type CommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (CommandResult, error)
}

type Runner struct{}

func (Runner) Run(ctx context.Context, name string, args ...string) (CommandResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)

	stdout, err := cmd.Output()

	result := CommandResult{
		Stdout: stdout,
	}

	if err == nil {
		return result, nil
	}

	if exitErr, ok := err.(*exec.ExitError); ok {
		result.Stderr = exitErr.Stderr
		result.ExitCode = exitErr.ExitCode()
	}

	return result, err
}
