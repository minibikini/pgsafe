package output_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/output"
	"github.com/minibikini/pgsafe/internal/restore"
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
	if !strings.Contains(out, "WAL archive") || !strings.Contains(out, "disabled") {
		t.Errorf("expected output to contain WAL archive disabled")
	}
	if !strings.Contains(out, "Last verified recovery") {
		t.Errorf("expected output to contain Last verified recovery")
	}
	if !strings.Contains(out, "Verified backup label") {
		t.Errorf("expected output to contain Verified backup label")
	}
}

func TestRenderStatus_ForeignOrMissingDrill_NeverVerified(t *testing.T) {
	report := domain.Report{
		Status: domain.RecoveryUnsafe,
		Facts: domain.Facts{
			Postgres: domain.PostgresFacts{
				Running:          true,
				Version:          "18.2",
				SystemIdentifier: "1111111111",
			},
			PgBackRest: domain.PgBackRestFacts{
				Backups: []domain.BackupFacts{
					{Label: "20260901-100000F"},
				},
			},
			Recovery: domain.RecoveryFacts{
				LastDrill: &domain.DrillFacts{
					SchemaVersion:    1,
					Status:           "success",
					FinishedAt:       time.Now().UTC(),
					SystemIdentifier: "9999999999", // Foreign cluster!
					BackupLabel:      "20260901-100000F",
				},
			},
		},
	}

	var buf bytes.Buffer
	if err := output.RenderStatus(&buf, report); err != nil {
		t.Fatalf("RenderStatus failed: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "never") {
		t.Errorf("expected Last verified recovery to be never for foreign drill, got:\n%s", out)
	}
	if !strings.Contains(out, "none") {
		t.Errorf("expected Verified backup label to be none for foreign drill, got:\n%s", out)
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

func TestRenderRestore_Success(t *testing.T) {
	report := restore.RestoreReport{
		SchemaVersion:            1,
		ToolVersion:              "0.1.0",
		Status:                   "success",
		Stanza:                   "main",
		BackupLabel:              "20260903-160000F",
		TargetPath:               "/var/lib/postgresql/restored",
		VerifiedSystemIdentifier: "7679569746324439633",
		DatabaseCount:            3,
		DurationSeconds:          5,
	}

	var buf bytes.Buffer
	if err := output.RenderRestore(&buf, report); err != nil {
		t.Fatalf("RenderRestore failed: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "✓ PostgreSQL Cluster Restored and Verified") {
		t.Errorf("expected success banner, got: %s", out)
	}
	if !strings.Contains(out, "20260903-160000F") {
		t.Errorf("expected backup label, got: %s", out)
	}
	if !strings.Contains(out, "/var/lib/postgresql/restored") {
		t.Errorf("expected target path, got: %s", out)
	}
}

func TestRenderRestore_Failed(t *testing.T) {
	report := restore.RestoreReport{
		SchemaVersion: 1,
		ToolVersion:   "0.1.0",
		Status:        "failed",
		Stanza:        "main",
		Error: &domain.OpError{
			Code:    "target_directory_not_empty",
			Message: "target directory exists and contains files",
		},
	}

	var buf bytes.Buffer
	if err := output.RenderRestore(&buf, report); err != nil {
		t.Fatalf("RenderRestore failed: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "✗ Restore failed [target_directory_not_empty]") {
		t.Errorf("expected failed banner, got: %s", out)
	}
}

func TestRenderRestoreJSON(t *testing.T) {
	report := restore.RestoreReport{
		SchemaVersion:            1,
		ToolVersion:              "0.1.0",
		Status:                   "success",
		Stanza:                   "main",
		BackupLabel:              "20260903-160000F",
		TargetPath:               "/var/lib/postgresql/restored",
		VerifiedSystemIdentifier: "7679569746324439633",
		DatabaseCount:            3,
		DurationSeconds:          5,
	}

	var buf bytes.Buffer
	if err := output.RenderRestoreJSON(&buf, report); err != nil {
		t.Fatalf("RenderRestoreJSON failed: %v", err)
	}

	var decoded restore.RestoreReport
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("failed to decode JSON: %v", err)
	}
	if decoded.Status != "success" || decoded.BackupLabel != "20260903-160000F" {
		t.Errorf("decoded JSON mismatch: %+v", decoded)
	}
}
