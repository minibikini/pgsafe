//go:build integration

package integration_test

import (
	"context"
	"fmt"
	osexec "os/exec"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	pkgexec "github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/health"
	"github.com/minibikini/pgsafe/internal/pgbackrest"
	"github.com/minibikini/pgsafe/internal/postgres"
)

type mockRunner struct {
	lookPathFn func(file string) (string, error)
	runFn      func(ctx context.Context, name string, args ...string) (pkgexec.CommandResult, error)
}

func (m *mockRunner) LookPath(file string) (string, error) {
	if m.lookPathFn != nil {
		return m.lookPathFn(file)
	}
	return "/usr/bin/" + file, nil
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) (pkgexec.CommandResult, error) {
	if m.runFn != nil {
		return m.runFn(ctx, name, args...)
	}
	return pkgexec.CommandResult{}, nil
}

func TestPostgresVersionMatrix(t *testing.T) {
	versions := []struct {
		major int
		image string
		port  string
	}{
		{major: 15, image: "postgres:15-alpine", port: "54325"},
		{major: 16, image: "postgres:16-alpine", port: "54326"},
		{major: 17, image: "postgres:17-alpine", port: "54327"},
		{major: 18, image: "postgres:18-alpine", port: "54328"},
	}

	for _, v := range versions {
		v := v
		t.Run(fmt.Sprintf("PostgreSQL_%d", v.major), func(t *testing.T) {
			containerName := fmt.Sprintf("pgsafe-test-pg%d-%d", v.major, time.Now().UnixNano())

			runCmd := osexec.Command("docker", "run", "-d", "--rm",
				"--name", containerName,
				"-e", "POSTGRES_PASSWORD=postgres",
				"-e", "POSTGRES_DB=postgres",
				"-p", fmt.Sprintf("%s:5432", v.port),
				v.image,
			)
			if out, err := runCmd.CombinedOutput(); err != nil {
				t.Fatalf("failed to start container %s: %v, output: %s", v.image, err, string(out))
			}
			defer func() {
				_ = osexec.Command("docker", "stop", "-t", "1", containerName).Run()
			}()

			connStr := fmt.Sprintf("host=127.0.0.1 port=%s user=postgres password=postgres dbname=postgres sslmode=disable", v.port)

			var pFacts domain.PostgresFacts
			var wFacts domain.WALFacts
			var inspectErr error

			for attempt := 0; attempt < 30; attempt++ {
				time.Sleep(500 * time.Millisecond)
				inspector := &postgres.Inspector{
					TargetConnStr: connStr,
					Connector: func(ctx context.Context, _ string) (postgres.Connection, error) {
						return postgres.DefaultConnector(ctx, connStr)
					},
				}
				p, w, err := inspector.Inspect(context.Background())
				if err == nil && p.Inspectable {
					pFacts = p
					wFacts = w
					inspectErr = nil
					break
				}
				inspectErr = err
			}

			if inspectErr != nil || !pFacts.Inspectable {
				t.Fatalf("failed to inspect PG %d: %v", v.major, inspectErr)
			}

			if pFacts.MajorVersion != v.major {
				t.Errorf("expected major version %d, got %d", v.major, pFacts.MajorVersion)
			}

			if pFacts.SystemIdentifier == "" {
				t.Errorf("expected non-empty SystemIdentifier for PG %d", v.major)
			}

			// Test pgBackRest matching with real system-id from running container
			t.Run("pgBackRest_MatchingSystemID", func(t *testing.T) {
				matchingJSON := fmt.Sprintf(`[
					{
						"name": "main",
						"status": {"code": 0, "message": "ok"},
						"db": [{"id": 1, "system-id": %s, "version": "%d"}],
						"backup": [{"label": "20260830-010000F", "type": "full", "timestamp": {"start": 1788051600, "stop": 1788055200}}]
					}
				]`, pFacts.SystemIdentifier, v.major)

				runner := &mockRunner{
					runFn: func(ctx context.Context, name string, args ...string) (pkgexec.CommandResult, error) {
						if len(args) > 0 && args[0] == "version" {
							return pkgexec.CommandResult{Stdout: []byte("pgBackRest 2.50\n"), ExitCode: 0}, nil
						}
						return pkgexec.CommandResult{Stdout: []byte(matchingJSON), ExitCode: 0}, nil
					},
				}

				pgbrInspector := pgbackrest.NewInspector(runner)
				pgbrFacts, err := pgbrInspector.Inspect(context.Background(), pFacts, wFacts)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				if !pgbrFacts.Configured || pgbrFacts.MatchStatus != domain.StanzaMatchMatched {
					t.Fatalf("expected matching stanza, got configured=%v match_status=%s", pgbrFacts.Configured, pgbrFacts.MatchStatus)
				}
			})

			t.Run("pgBackRest_MismatchedSystemID", func(t *testing.T) {
				mismatchJSON := fmt.Sprintf(`[
					{
						"name": "main",
						"status": {"code": 0, "message": "ok"},
						"db": [{"id": 1, "system-id": 9999999999999999999, "version": "%d"}],
						"backup": [{"label": "20260830-010000F", "type": "full", "timestamp": {"start": 1788051600, "stop": 1788055200}}]
					}
				]`, v.major)

				runner := &mockRunner{
					runFn: func(ctx context.Context, name string, args ...string) (pkgexec.CommandResult, error) {
						if len(args) > 0 && args[0] == "version" {
							return pkgexec.CommandResult{Stdout: []byte("pgBackRest 2.50\n"), ExitCode: 0}, nil
						}
						return pkgexec.CommandResult{Stdout: []byte(mismatchJSON), ExitCode: 0}, nil
					},
				}

				pgbrInspector := pgbackrest.NewInspector(runner)
				pgbrFacts, err := pgbrInspector.Inspect(context.Background(), pFacts, wFacts)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				if pgbrFacts.Configured || pgbrFacts.MatchStatus != domain.StanzaMatchMismatch {
					t.Fatalf("expected mismatch, got configured=%v match_status=%s", pgbrFacts.Configured, pgbrFacts.MatchStatus)
				}

				evaluator := health.NewEvaluator()
				report := evaluator.Evaluate(domain.Facts{
					Postgres:   pFacts,
					WAL:        wFacts,
					PgBackRest: pgbrFacts,
				})

				if report.Status != domain.RecoveryUnsafe {
					t.Errorf("expected status UNSAFE on system-id mismatch, got %s", report.Status)
				}
			})
		})
	}
}
