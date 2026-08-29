package pgbackrest_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/pgbackrest"
)

type fakeRunner struct {
	runFn func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	if f.runFn != nil {
		return f.runFn(ctx, name, args...)
	}
	return exec.CommandResult{}, errors.New("command not found")
}

func TestPgBackRestInspector_NotInstalled(t *testing.T) {
	fake := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			return exec.CommandResult{ExitCode: 127}, errors.New("exec: \"pgbackrest\": executable file not found in $PATH")
		},
	}

	inspector := pgbackrest.NewInspector(fake)
	facts, err := inspector.Inspect(context.Background(), domain.PostgresFacts{}, domain.WALFacts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if facts.Installed {
		t.Errorf("expected installed=false, got true")
	}
}

func TestPgBackRestInspector_Installed_Configured_WithBackups(t *testing.T) {
	sampleJSON := `[
		{
			"name": "main",
			"status": {
				"code": 0,
				"message": "ok"
			},
			"db": [
				{
					"id": 1,
					"system-id": 7123456789,
					"version": "18"
				}
			],
			"backup": [
				{
					"label": "20260830-010000F",
					"type": "full",
					"timestamp": {
						"start": 1788051600,
						"stop": 1788055200
					}
				}
			]
		}
	]`

	fake := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if len(args) > 0 && args[0] == "version" {
				return exec.CommandResult{Stdout: []byte("pgBackRest 2.50\n"), ExitCode: 0}, nil
			}
			return exec.CommandResult{Stdout: []byte(sampleJSON), ExitCode: 0}, nil
		},
	}

	inspector := pgbackrest.NewInspector(fake)
	wal := domain.WALFacts{
		ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
	}
	facts, err := inspector.Inspect(context.Background(), domain.PostgresFacts{}, wal)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !facts.Installed {
		t.Errorf("expected installed=true")
	}
	if facts.Version != "2.50" {
		t.Errorf("expected version 2.50, got %s", facts.Version)
	}
	if !facts.Configured {
		t.Errorf("expected configured=true")
	}
	if facts.Stanza != "main" {
		t.Errorf("expected stanza main, got %s", facts.Stanza)
	}
	if facts.RepositoryOK == nil || !*facts.RepositoryOK {
		t.Errorf("expected repository_ok=true")
	}
	if len(facts.Backups) != 1 {
		t.Fatalf("expected 1 backup, got %d", len(facts.Backups))
	}
	if facts.Backups[0].Label != "20260830-010000F" {
		t.Errorf("expected label 20260830-010000F, got %s", facts.Backups[0].Label)
	}
	if facts.Backups[0].StoppedAt != time.Unix(1788055200, 0).UTC() {
		t.Errorf("expected stopped_at %v, got %v", time.Unix(1788055200, 0).UTC(), facts.Backups[0].StoppedAt)
	}
}

func TestPgBackRestInspector_RepositoryError(t *testing.T) {
	sampleJSON := `[
		{
			"name": "main",
			"status": {
				"code": 1,
				"message": "repo error"
			},
			"backup": []
		}
	]`

	fake := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if len(args) > 0 && args[0] == "version" {
				return exec.CommandResult{Stdout: []byte("pgBackRest 2.50\n"), ExitCode: 0}, nil
			}
			return exec.CommandResult{Stdout: []byte(sampleJSON), ExitCode: 0}, nil
		},
	}

	inspector := pgbackrest.NewInspector(fake)
	facts, err := inspector.Inspect(context.Background(), domain.PostgresFacts{}, domain.WALFacts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if facts.RepositoryOK == nil || *facts.RepositoryOK {
		t.Errorf("expected repository_ok=false")
	}
}
