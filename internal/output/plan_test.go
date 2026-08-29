package output_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/output"
)

func TestRenderPlan_Human(t *testing.T) {
	doc := domain.PlanDocument{
		SchemaVersion: 1,
		ToolVersion:   "0.1.0",
		GeneratedAt:   time.Date(2026, 8, 30, 5, 0, 0, 0, time.UTC),
		TargetCluster: domain.ClusterIdentifier{
			MajorVersion:     16,
			SystemIdentifier: "1234567890",
		},
		CurrentStatus:   domain.RecoveryUnsafe,
		RequiresRestart: true,
		Operations: []domain.Operation{
			{
				ID:       "install_pgbackrest",
				Kind:     domain.OpPackageInstall,
				Category: domain.CategoryPackages,
				Action:   domain.ActionAdd,
				Summary:  "pgbackrest",
			},
			{
				ID:       "write_postgres_conf",
				Kind:     domain.OpPostgresConfigWrite,
				Category: domain.CategoryPostgres,
				Action:   domain.ActionAdd,
				Summary:  "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
			},
			{
				ID:       "write_pgbackrest_conf",
				Kind:     domain.OpFileWrite,
				Category: domain.CategoryFiles,
				Action:   domain.ActionAdd,
				Summary:  "/etc/pgbackrest/conf.d/pgsafe.conf",
			},
			{
				ID:       "create_stanza",
				Kind:     domain.OpStanzaCreate,
				Category: domain.CategoryRepository,
				Action:   domain.ActionAdd,
				Summary:  `create stanza "main"`,
			},
			{
				ID:       "create_full_timer",
				Kind:     domain.OpSystemdUnitWrite,
				Category: domain.CategoryScheduling,
				Action:   domain.ActionAdd,
				Summary:  "pgsafe-backup-full.timer (Sun *-*-* 02:00:00)",
			},
			{
				ID:       "restart_postgresql",
				Kind:     domain.OpServiceRestart,
				Category: domain.CategoryService,
				Action:   domain.ActionModify,
				Summary:  "PostgreSQL restart required",
			},
		},
	}

	var buf bytes.Buffer
	err := output.RenderPlan(&buf, doc)
	if err != nil {
		t.Fatalf("unexpected render error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "PostgreSQL 16") {
		t.Errorf("expected version header in output, got: %s", out)
	}
	if !strings.Contains(out, "RECOVERY: UNSAFE") {
		t.Errorf("expected UNSAFE status in output, got: %s", out)
	}
	if !strings.Contains(out, "+ pgbackrest") {
		t.Errorf("expected package op in output, got: %s", out)
	}
	if !strings.Contains(out, "+ /etc/postgresql/16/main/conf.d/99-pgsafe.conf") {
		t.Errorf("expected postgres op in output, got: %s", out)
	}
	if !strings.Contains(out, "! PostgreSQL restart required") {
		t.Errorf("expected service op in output, got: %s", out)
	}
	if !strings.Contains(out, "No changes have been made.") {
		t.Errorf("expected safety notice in output, got: %s", out)
	}
}

func TestRenderPlanJSON(t *testing.T) {
	doc := domain.PlanDocument{
		SchemaVersion: 1,
		ToolVersion:   "0.1.0",
		CurrentStatus: domain.RecoveryUnsafe,
	}

	var buf bytes.Buffer
	err := output.RenderPlanJSON(&buf, doc)
	if err != nil {
		t.Fatalf("unexpected error rendering JSON: %v", err)
	}

	if !strings.Contains(buf.String(), `"schema_version": 1`) {
		t.Errorf("expected schema_version in JSON, got: %s", buf.String())
	}
}
