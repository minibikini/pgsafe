package exec

import (
	"context"
	"errors"
	"os/exec"
)

type CommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (CommandResult, error)
	LookPath(file string) (string, error)
}

type Runner struct{}

func (Runner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (Runner) Run(ctx context.Context, name string, args ...string) (CommandResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)

	stdout, err := cmd.Output()
	result := CommandResult{
		Stdout: stdout,
	}

	if err == nil {
		return result, nil
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		result.Stderr = exitErr.Stderr
		result.ExitCode = exitErr.ExitCode()
		return result, err
	}

	var execErr *exec.Error
	if errors.As(err, &execErr) {
		if errors.Is(execErr.Err, exec.ErrNotFound) {
			result.ExitCode = 127
		} else {
			result.ExitCode = 126
		}
		result.Stderr = []byte(execErr.Error())
		return result, err
	}

	result.ExitCode = -1
	result.Stderr = []byte(err.Error())
	return result, err
}
