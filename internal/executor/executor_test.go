package executor_test

import (
	"context"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/exec"
	"github.com/minibikini/pgsafe/internal/executor"
)

type fakeRunner struct {
	runFn func(ctx context.Context, name string, args ...string) (exec.CommandResult, error)
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	return "/usr/bin/" + file, nil
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
	if f.runFn != nil {
		return f.runFn(ctx, name, args...)
	}
	return exec.CommandResult{ExitCode: 0}, nil
}

type fakeDiscoverer struct {
	facts domain.Facts
	err   error
}

func (f *fakeDiscoverer) Discover(ctx context.Context) (domain.Facts, error) {
	return f.facts, f.err
}

func (f *fakeDiscoverer) DiscoverPlanningState(ctx context.Context, managedConfPath string, repoCfg domain.RepositoryConfig) (domain.PlanningState, error) {
	return domain.PlanningState{Recovery: f.facts}, f.err
}

func TestValidator_ForgedPlan_RejectsDangerousPaths(t *testing.T) {
	doc := domain.PlanDocument{
		SchemaVersion: 1,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "1234567890",
		},
		Operations: []domain.Operation{
			{
				ID:   "evil_write",
				Kind: domain.OpFileWrite,
				File: &domain.FileOperation{
					Path:        "/etc/sudoers",
					Content:     "ALL ALL=(ALL) NOPASSWD: ALL",
					Owner:       "root",
					Group:       "postgres",
					Permissions: "0640",
				},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected validation error on forged plan file path")
	}

	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation error, got: %v", err)
	}
}

func TestValidator_ForgedPlan_RejectsDangerousUnits(t *testing.T) {
	doc := domain.PlanDocument{
		SchemaVersion: 1,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "1234567890",
		},
		Operations: []domain.Operation{
			{
				ID:   "evil_service",
				Kind: domain.OpSystemdUnitWrite,
				Systemd: &domain.SystemdOperation{
					UnitName: "evil-miner.service",
					Content:  "[Unit]\nDescription=Evil",
				},
			},
		},
	}

	err := executor.ValidatePlanDocument(doc)
	if err == nil {
		t.Fatalf("expected validation error on unauthorized systemd unit")
	}

	appErr, ok := err.(*executor.ApplyError)
	if !ok || appErr.Code != "plan_security_violation" {
		t.Errorf("expected plan_security_violation error, got: %v", err)
	}
}

func TestExecutor_TargetIdentityMismatch_BlocksApply(t *testing.T) {
	runner := &fakeRunner{}
	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "DIFFERENT_SYSTEM_ID",
			},
		},
	}

	execEngine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
	}

	doc := domain.PlanDocument{
		SchemaVersion: 1,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "EXPECTED_SYSTEM_ID",
		},
		Operations: []domain.Operation{
			{
				ID:       "install_pkg",
				Kind:     domain.OpPackageInstall,
				Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
				Category: domain.CategoryPackages,
				Action:   domain.ActionAdd,
			},
		},
	}

	report, err := execEngine.Execute(context.Background(), doc, executor.ExecuteOptions{})
	if err == nil {
		t.Fatalf("expected error when system_identifier does not match")
	}

	if report.Status != executor.ApplyStatusBlocked {
		t.Errorf("expected report status blocked, got: %s", report.Status)
	}
	if report.MutationStarted {
		t.Errorf("expected MutationStarted=false")
	}
	if report.Error.Code != "target_cluster_mismatch" {
		t.Errorf("expected error code target_cluster_mismatch, got: %s", report.Error.Code)
	}
}

func TestExecutor_DryRun_NoMutations(t *testing.T) {
	var ranCommands []string
	runner := &fakeRunner{
		runFn: func(ctx context.Context, name string, args ...string) (exec.CommandResult, error) {
			ranCommands = append(ranCommands, name)
			return exec.CommandResult{ExitCode: 0}, nil
		},
	}

	disc := &fakeDiscoverer{
		facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Inspectable:      true,
				MajorVersion:     16,
				ClusterName:      "main",
				ServiceUnit:      "postgresql@16-main.service",
				SystemIdentifier: "1234567890",
			},
		},
	}

	execEngine := &executor.Executor{
		Runner:     runner,
		Discoverer: disc,
	}

	doc := domain.PlanDocument{
		SchemaVersion: 1,
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
			SystemIdentifier: "1234567890",
		},
		Operations: []domain.Operation{
			{
				ID:       "install_pkg",
				Kind:     domain.OpPackageInstall,
				Package:  &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"},
				Category: domain.CategoryPackages,
				Action:   domain.ActionAdd,
			},
		},
	}

	report, err := execEngine.Execute(context.Background(), doc, executor.ExecuteOptions{DryRun: true})
	if err != nil {
		t.Fatalf("unexpected error on dry-run: %v", err)
	}

	if report.Status != executor.ApplyStatusConverged {
		t.Errorf("expected status converged on valid dry-run, got: %s", report.Status)
	}
	if report.MutationStarted {
		t.Errorf("expected MutationStarted=false on dry-run")
	}

	// Verify no apt-get / mutating commands were executed
	for _, cmd := range ranCommands {
		if cmd == "apt-get" || cmd == "systemctl" {
			t.Errorf("unexpected mutating command executed during dry run: %s", cmd)
		}
	}
}

func TestExecutor_CalculatePlanID_Deterministic(t *testing.T) {
	doc1 := domain.PlanDocument{
		SchemaVersion: 1,
		GeneratedAt:   time.Date(2026, 8, 30, 5, 0, 0, 0, time.UTC),
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			SystemIdentifier: "1234567890",
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
		},
		Operations: []domain.Operation{
			{ID: "install_pgbackrest", Kind: domain.OpPackageInstall, Package: &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"}},
		},
	}

	doc2 := domain.PlanDocument{
		SchemaVersion: 1,
		GeneratedAt:   time.Date(2026, 8, 30, 6, 0, 0, 0, time.UTC), // different timestamp
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			SystemIdentifier: "1234567890",
			ClusterName:      "main",
			ServiceUnit:      "postgresql@16-main.service",
		},
		Operations: []domain.Operation{
			{ID: "install_pgbackrest", Kind: domain.OpPackageInstall, Package: &domain.PackageOperation{Name: "pgbackrest", Manager: "apt"}},
		},
	}

	id1 := executor.CalculatePlanID(doc1)
	id2 := executor.CalculatePlanID(doc2)

	if id1 == "" || id2 == "" {
		t.Fatalf("expected non-empty plan IDs")
	}
	if id1 != id2 {
		t.Errorf("expected deterministic plan ID across identical operations, got %s != %s", id1, id2)
	}
}
