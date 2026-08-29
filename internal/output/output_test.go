package output_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/output"
)

func TestRenderJSON(t *testing.T) {
	report := domain.Report{
		SchemaVersion: 1,
		ToolVersion:   "0.1.0",
		GeneratedAt:   time.Date(2026, 8, 30, 4, 0, 0, 0, time.UTC),
		Status:        domain.RecoveryUnsafe,
		Facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:      true,
				Version:      "18.2",
				MajorVersion: 18,
			},
		},
		Checks: []domain.CheckResult{
			{
				ID:      "postgres.running",
				Status:  domain.CheckPass,
				Summary: "PostgreSQL running",
			},
		},
	}

	var buf bytes.Buffer
	if err := output.RenderJSON(&buf, report); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}

	var decoded domain.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("Failed to deserialize output: %v", err)
	}

	if decoded.Status != domain.RecoveryUnsafe {
		t.Errorf("expected status unsafe, got %s", decoded.Status)
	}
	if decoded.Facts.Postgres.Version != "18.2" {
		t.Errorf("expected version 18.2, got %s", decoded.Facts.Postgres.Version)
	}
}

func TestRenderStatus_Human(t *testing.T) {
	report := domain.Report{
		Status: domain.RecoveryUnsafe,
		Facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running: true,
				Version: "18.2",
			},
			WAL: domain.WALFacts{
				ArchiveMode: "off",
			},
		},
	}

	var buf bytes.Buffer
	if err := output.RenderStatus(&buf, report); err != nil {
		t.Fatalf("RenderStatus failed: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "PostgreSQL 18.2") {
		t.Errorf("expected output to contain PostgreSQL 18.2")
	}
	if !strings.Contains(out, "RECOVERY: UNSAFE") {
		t.Errorf("expected output to contain RECOVERY: UNSAFE")
	}
	if !strings.Contains(out, "WAL archive        disabled") {
		t.Errorf("expected output to contain WAL archive disabled")
	}
}

func TestRenderDoctor_Human(t *testing.T) {
	report := domain.Report{
		Status: domain.RecoveryUnsafe,
		Facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:       true,
				Version:       "18.2",
				DataDirectory: "/var/lib/postgresql/18/main",
			},
			PgBackRest: domain.PgBackRestFacts{
				Stanza: "main",
			},
		},
		Checks: []domain.CheckResult{
			{
				ID:      "postgres.running",
				Status:  domain.CheckPass,
				Summary: "PostgreSQL running",
			},
			{
				ID:      "wal.archive_mode",
				Status:  domain.CheckFail,
				Summary: "archive_mode = off",
			},
		},
	}

	var buf bytes.Buffer
	if err := output.RenderDoctor(&buf, report); err != nil {
		t.Fatalf("RenderDoctor failed: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "✓ PostgreSQL running") {
		t.Errorf("expected check ✓ PostgreSQL running")
	}
	if !strings.Contains(out, "✗ archive_mode = off") {
		t.Errorf("expected check ✗ archive_mode = off")
	}
	if !strings.Contains(out, "1 critical recovery problem found.") {
		t.Errorf("expected failure summary count")
	}
}
