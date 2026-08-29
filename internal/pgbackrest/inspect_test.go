package pgbackrest_test

import (
	"context"
	"errors"
	"testing"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/pgbackrest"
)

type fakeRunner struct {
	lookPathFn func(file string) (string, error)
	runFn      func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if f.lookPathFn != nil {
		return f.lookPathFn(file)
	}
	return "/usr/bin/" + file, nil
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	if f.runFn != nil {
		return f.runFn(ctx, name, args...)
	}
	return exec.CommandResult{}, errors.New("command not found")
}

func TestPgBackRestInspector_NotInstalled(t *testing.T) {
	fake := &fakeRunner{
		lookPathFn: func(file string) (string, error) {
			return "", errors.New("not found in PATH")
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

func TestPgBackRestInspector_TargetStanza_SystemIDMatch(t *testing.T) {
	sampleJSON := `[
		{
			"name": "main",
			"status": {"code": 0, "message": "ok"},
			"db": [{"id": 1, "system-id": 1111111111, "version": "18"}],
			"backup": [{"label": "20260830-010000F", "type": "full", "timestamp": {"start": 1788051600, "stop": 1788055200}}]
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
	pg := domain.PostgresFacts{
		SystemIdentifier: "1111111111",
	}
	wal := domain.WALFacts{
		ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
	}

	facts, err := inspector.Inspect(context.Background(), pg, wal)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !facts.Configured || facts.MatchStatus != domain.StanzaMatchMatched || facts.Stanza != "main" {
		t.Errorf("expected main matched, got configured=%v match_status=%s stanza=%s", facts.Configured, facts.MatchStatus, facts.Stanza)
	}
}

func TestPgBackRestInspector_TargetStanza_SystemIDMismatch(t *testing.T) {
	sampleJSON := `[
		{
			"name": "main",
			"status": {"code": 0, "message": "ok"},
			"db": [{"id": 1, "system-id": 9999999999, "version": "18"}],
			"backup": [{"label": "20260830-010000F", "type": "full", "timestamp": {"start": 1788051600, "stop": 1788055200}}]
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
	pg := domain.PostgresFacts{
		SystemIdentifier: "1111111111",
	}
	wal := domain.WALFacts{
		ArchiveCommand: "pgbackrest --stanza=main archive-push %p",
	}

	facts, err := inspector.Inspect(context.Background(), pg, wal)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if facts.Configured || facts.MatchStatus != domain.StanzaMatchMismatch {
		t.Errorf("expected match_status=mismatch, configured=false, got match_status=%s configured=%v", facts.MatchStatus, facts.Configured)
	}
	if facts.InspectionError != "" {
		t.Errorf("mismatch is not an inspection error; expected empty InspectionError, got %s", facts.InspectionError)
	}
}

func TestPgBackRestInspector_NoTargetStanza_AmbiguousSystemID(t *testing.T) {
	sampleJSON := `[
		{
			"name": "cluster_primary",
			"status": {"code": 0, "message": "ok"},
			"db": [{"id": 1, "system-id": 1111111111, "version": "18"}],
			"backup": []
		},
		{
			"name": "cluster_replica",
			"status": {"code": 0, "message": "ok"},
			"db": [{"id": 1, "system-id": 1111111111, "version": "18"}],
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
	pg := domain.PostgresFacts{
		SystemIdentifier: "1111111111",
	}

	facts, err := inspector.Inspect(context.Background(), pg, domain.WALFacts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if facts.Configured || facts.MatchStatus != domain.StanzaMatchAmbiguous {
		t.Errorf("expected match_status=ambiguous, configured=false, got match_status=%s configured=%v", facts.MatchStatus, facts.Configured)
	}
}

func TestPgBackRestInspector_PermissionDenied(t *testing.T) {
	fake := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			if len(args) > 0 && args[0] == "version" {
				return exec.CommandResult{Stdout: []byte("pgBackRest 2.50\n"), ExitCode: 0}, nil
			}
			return exec.CommandResult{Stderr: []byte("ERROR: [025]: permission denied"), ExitCode: 25}, errors.New("exit code 25")
		},
	}

	inspector := pgbackrest.NewInspector(fake)
	facts, err := inspector.Inspect(context.Background(), domain.PostgresFacts{}, domain.WALFacts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if facts.Configured {
		t.Errorf("expected configured=false on permission denied")
	}
	if facts.InspectionError == "" {
		t.Errorf("expected non-empty InspectionError on permission denied")
	}
}
