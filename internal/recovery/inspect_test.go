package recovery_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/minibikini/pgsafe/internal/recovery"
)

func TestInspector_MissingFile(t *testing.T) {
	insp := &recovery.DefaultInspector{
		StatePath: filepath.Join(t.TempDir(), "nonexistent.json"),
	}

	facts, err := insp.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if facts.LastDrill != nil {
		t.Errorf("expected nil LastDrill, got %+v", facts.LastDrill)
	}
	if facts.InspectionError != "" {
		t.Errorf("expected empty InspectionError, got %q", facts.InspectionError)
	}
}

func TestInspector_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "drill.json")
	if err := os.WriteFile(p, []byte("   \n"), 0644); err != nil {
		t.Fatal(err)
	}

	insp := &recovery.DefaultInspector{StatePath: p}
	facts, err := insp.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if facts.LastDrill != nil {
		t.Errorf("expected nil LastDrill on empty file, got %+v", facts.LastDrill)
	}
	if facts.InspectionError == "" {
		t.Errorf("expected non-empty InspectionError on empty file")
	}
}

func TestInspector_MalformedJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "drill.json")
	if err := os.WriteFile(p, []byte("{corrupt json"), 0644); err != nil {
		t.Fatal(err)
	}

	insp := &recovery.DefaultInspector{StatePath: p}
	facts, err := insp.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if facts.LastDrill != nil {
		t.Errorf("expected nil LastDrill on corrupt json, got %+v", facts.LastDrill)
	}
	if facts.InspectionError == "" {
		t.Errorf("expected non-empty InspectionError on corrupt json")
	}
}

func TestInspector_UnsupportedSchemaVersion(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "drill.json")
	content := `{
		"schema_version": 99,
		"status": "success",
		"finished_at": "2026-09-02T12:00:00Z",
		"rto_seconds": 10,
		"system_identifier": "789",
		"backup_label": "20260902-120000F"
	}`
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	insp := &recovery.DefaultInspector{StatePath: p}
	facts, err := insp.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if facts.LastDrill != nil {
		t.Errorf("expected nil LastDrill on unknown schema_version, got %+v", facts.LastDrill)
	}
	if facts.InspectionError == "" {
		t.Errorf("expected non-empty InspectionError on unsupported schema_version")
	}
}

func TestWriteDrillState_AtomicAndReadable(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "drill.json")

	now := time.Now().UTC().Truncate(time.Second)
	state := recovery.StoredDrillState{
		SchemaVersion:    recovery.CurrentDrillSchemaVersion,
		Status:           "success",
		FinishedAt:       now,
		RTOSeconds:       42,
		SystemIdentifier: "7123456789012345678",
		BackupLabel:      "20260902-120000F",
		ToolVersion:      "0.1.0",
	}

	if err := recovery.WriteDrillState(p, state); err != nil {
		t.Fatalf("WriteDrillState failed: %v", err)
	}

	insp := &recovery.DefaultInspector{StatePath: p}
	facts, err := insp.Inspect(context.Background())
	if err != nil {
		t.Fatalf("unexpected Inspect error: %v", err)
	}
	if facts.InspectionError != "" {
		t.Fatalf("unexpected InspectionError: %s", facts.InspectionError)
	}
	if facts.LastDrill == nil {
		t.Fatalf("expected non-nil LastDrill")
	}

	ld := facts.LastDrill
	if ld.SchemaVersion != 1 || ld.Status != "success" || ld.RTOSeconds != 42 ||
		ld.SystemIdentifier != "7123456789012345678" || ld.BackupLabel != "20260902-120000F" ||
		ld.ToolVersion != "0.1.0" || !ld.FinishedAt.Equal(now) {
		t.Errorf("deserialized drill facts mismatch: %+v", ld)
	}
}

func TestInspector_StrictStructuralValidation(t *testing.T) {
	testCases := []struct {
		name    string
		content string
	}{
		{
			name: "legacy pass status rejected",
			content: `{
				"schema_version": 1,
				"status": "pass",
				"finished_at": "2026-09-02T12:00:00Z",
				"rto_seconds": 10,
				"system_identifier": "7123456789012345678",
				"backup_label": "20260902-120000F",
				"tool_version": "0.1.0"
			}`,
		},
		{
			name: "non-numeric system_identifier rejected",
			content: `{
				"schema_version": 1,
				"status": "success",
				"finished_at": "2026-09-02T12:00:00Z",
				"rto_seconds": 10,
				"system_identifier": "cluster-prod-123",
				"backup_label": "20260902-120000F",
				"tool_version": "0.1.0"
			}`,
		},
		{
			name: "future finished_at rejected",
			content: `{
				"schema_version": 1,
				"status": "success",
				"finished_at": "2030-01-01T00:00:00Z",
				"rto_seconds": 10,
				"system_identifier": "7123456789012345678",
				"backup_label": "20260902-120000F",
				"tool_version": "0.1.0"
			}`,
		},
		{
			name: "zero rto_seconds rejected",
			content: `{
				"schema_version": 1,
				"status": "success",
				"finished_at": "2026-09-02T12:00:00Z",
				"rto_seconds": 0,
				"system_identifier": "7123456789012345678",
				"backup_label": "20260902-120000F",
				"tool_version": "0.1.0"
			}`,
		},
		{
			name: "empty tool_version rejected",
			content: `{
				"schema_version": 1,
				"status": "success",
				"finished_at": "2026-09-02T12:00:00Z",
				"rto_seconds": 10,
				"system_identifier": "7123456789012345678",
				"backup_label": "20260902-120000F",
				"tool_version": ""
			}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "drill.json")
			if err := os.WriteFile(p, []byte(tc.content), 0644); err != nil {
				t.Fatal(err)
			}
			insp := &recovery.DefaultInspector{StatePath: p}
			facts, err := insp.Inspect(context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if facts.LastDrill != nil {
				t.Errorf("expected LastDrill to be nil for invalid schema in %s", tc.name)
			}
			if facts.InspectionError == "" {
				t.Errorf("expected non-empty InspectionError in %s", tc.name)
			}
		})
	}
}

func TestInspector_FilesystemTrustBoundary(t *testing.T) {
	validJSON := `{
		"schema_version": 1,
		"status": "success",
		"finished_at": "2026-09-02T12:00:00Z",
		"rto_seconds": 10,
		"system_identifier": "7123456789012345678",
		"backup_label": "20260902-120000F",
		"tool_version": "0.1.0"
	}`

	myUID := uint32(os.Geteuid())
	myGID := uint32(os.Getegid())

	t.Run("trusted state accepted", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		_ = os.Chmod(dir, 0755)
		if err := os.WriteFile(p, []byte(validJSON), 0644); err != nil {
			t.Fatal(err)
		}
		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.InspectionError != "" {
			t.Fatalf("expected no InspectionError, got: %s", facts.InspectionError)
		}
		if facts.LastDrill == nil {
			t.Fatalf("expected valid LastDrill")
		}
	})

	t.Run("parent symlink rejected", func(t *testing.T) {
		realDir := t.TempDir()
		p := filepath.Join(realDir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)

		symlinkDir := filepath.Join(t.TempDir(), "symlink_dir")
		if err := os.Symlink(realDir, symlinkDir); err != nil {
			t.Fatal(err)
		}

		insp := &recovery.DefaultInspector{
			StatePath:             filepath.Join(symlinkDir, "drill.json"),
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for parent symlink")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "symlink") {
			t.Errorf("expected symlink inspection error, got: %s", facts.InspectionError)
		}
	})

	t.Run("parent wrong owner rejected", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID + 9999, // mismatch!
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for parent wrong owner")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "untrusted owner") {
			t.Errorf("expected untrusted owner error, got: %s", facts.InspectionError)
		}
	})

	t.Run("parent group/world writable rejected", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.Chmod(dir, 0777)
		p := filepath.Join(dir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for 0777 parent")
		}
		if facts.InspectionError == "" || (!strings.Contains(facts.InspectionError, "unsafe permissions") && !strings.Contains(facts.InspectionError, "mode 0777")) {
			t.Errorf("expected unsafe permissions / mode 0777 error, got: %s", facts.InspectionError)
		}
	})

	t.Run("evidence symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real_drill.json")
		_ = os.WriteFile(realFile, []byte(validJSON), 0644)

		symlinkFile := filepath.Join(dir, "drill.json")
		if err := os.Symlink(realFile, symlinkFile); err != nil {
			t.Fatal(err)
		}

		insp := &recovery.DefaultInspector{
			StatePath:             symlinkFile,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for evidence symlink")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "symlink") {
			t.Errorf("expected symlink inspection error, got: %s", facts.InspectionError)
		}
	})

	t.Run("evidence wrong owner rejected", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID + 9999, // mismatch!
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for wrong file owner")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "untrusted owner") {
			t.Errorf("expected untrusted owner error, got: %s", facts.InspectionError)
		}
	})

	t.Run("evidence 0666 rejected", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)
		_ = os.Chmod(p, 0666)

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for 0666 file")
		}
		if facts.InspectionError == "" || (!strings.Contains(facts.InspectionError, "unsafe permissions") && !strings.Contains(facts.InspectionError, "mode 0666")) {
			t.Errorf("expected unsafe permissions / mode 0666 error, got: %s", facts.InspectionError)
		}
	})

	t.Run("non-regular evidence rejected", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		if err := os.Mkdir(p, 0755); err != nil {
			t.Fatal(err)
		}

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for non-regular evidence")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "not a regular file") {
			t.Errorf("expected not a regular file error, got: %s", facts.InspectionError)
		}
	})

	t.Run("ancestor group-writable rejected", func(t *testing.T) {
		base := t.TempDir()
		varDir := filepath.Join(base, "var")
		libDir := filepath.Join(varDir, "lib")
		pgsafeDir := filepath.Join(libDir, "pgsafe")
		_ = os.MkdirAll(pgsafeDir, 0755)
		_ = os.Chmod(base, 0755)
		_ = os.Chmod(varDir, 0755)
		_ = os.Chmod(libDir, 0775) // group-writable!
		_ = os.Chmod(pgsafeDir, 0755)

		p := filepath.Join(pgsafeDir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)
		_ = os.Chmod(p, 0644)

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
			AncestorsOverride:     []string{base, varDir, libDir},
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for group-writable ancestor")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "group- or world-writable") {
			t.Errorf("expected group-writable ancestor error, got: %s", facts.InspectionError)
		}
	})

	t.Run("ancestor world-writable rejected", func(t *testing.T) {
		base := t.TempDir()
		varDir := filepath.Join(base, "var")
		libDir := filepath.Join(varDir, "lib")
		pgsafeDir := filepath.Join(libDir, "pgsafe")
		_ = os.MkdirAll(pgsafeDir, 0755)
		_ = os.Chmod(base, 0755)
		_ = os.Chmod(varDir, 0777) // world-writable!
		_ = os.Chmod(libDir, 0755)
		_ = os.Chmod(pgsafeDir, 0755)

		p := filepath.Join(pgsafeDir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)
		_ = os.Chmod(p, 0644)

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
			AncestorsOverride:     []string{base, varDir, libDir},
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for world-writable ancestor")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "group- or world-writable") {
			t.Errorf("expected world-writable ancestor error, got: %s", facts.InspectionError)
		}
	})

	t.Run("ancestor symlink rejected", func(t *testing.T) {
		base := t.TempDir()
		realVar := filepath.Join(base, "real_var")
		_ = os.Mkdir(realVar, 0755)
		symlinkVar := filepath.Join(base, "var")
		if err := os.Symlink(realVar, symlinkVar); err != nil {
			t.Fatal(err)
		}
		libDir := filepath.Join(symlinkVar, "lib")
		pgsafeDir := filepath.Join(libDir, "pgsafe")
		_ = os.MkdirAll(pgsafeDir, 0755)

		p := filepath.Join(pgsafeDir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)
		_ = os.Chmod(p, 0644)

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
			AncestorsOverride:     []string{base, symlinkVar},
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for symlink ancestor")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "symlink") {
			t.Errorf("expected symlink ancestor error, got: %s", facts.InspectionError)
		}
	})

	t.Run("exact dir mode 0755 enforced", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		_ = os.WriteFile(p, []byte(validJSON), 0644)
		_ = os.Chmod(p, 0644)
		_ = os.Chmod(dir, 0700) // Not exact 0755!

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for 0700 dir mode")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "mode 0700") {
			t.Errorf("expected exact mode error, got: %s", facts.InspectionError)
		}
	})

	t.Run("exact file mode 0644 enforced", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		_ = os.Chmod(dir, 0755)
		_ = os.WriteFile(p, []byte(validJSON), 0644)
		_ = os.Chmod(p, 0600) // Not exact 0644!

		insp := &recovery.DefaultInspector{
			StatePath:             p,
			StrictFilesystemCheck: true,
			ExpectedUID:           myUID,
			ExpectedGID:           myGID,
		}
		facts, err := insp.Inspect(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if facts.LastDrill != nil {
			t.Errorf("expected LastDrill nil for 0600 file mode")
		}
		if facts.InspectionError == "" || !strings.Contains(facts.InspectionError, "mode 0600") {
			t.Errorf("expected exact mode error, got: %s", facts.InspectionError)
		}
	})
}

type mockTempFile struct {
	*os.File
	writeErr error
	syncErr  error
	closeErr error
}

func (m *mockTempFile) Write(p []byte) (int, error) {
	if m.writeErr != nil {
		return 0, m.writeErr
	}
	return m.File.Write(p)
}

func (m *mockTempFile) Sync() error {
	if m.syncErr != nil {
		return m.syncErr
	}
	return m.File.Sync()
}

func (m *mockTempFile) Close() error {
	_ = m.File.Close()
	if m.closeErr != nil {
		return m.closeErr
	}
	return nil
}

func TestWriteDrillState_FailureInjection(t *testing.T) {
	oldState := recovery.StoredDrillState{
		SchemaVersion:    1,
		Status:           "success",
		FinishedAt:       time.Now().UTC().Add(-10 * time.Minute),
		RTOSeconds:       5,
		SystemIdentifier: "1111111111",
		BackupLabel:      "20260901-000000F",
		ToolVersion:      "0.1.0",
	}

	newState := recovery.StoredDrillState{
		SchemaVersion:    1,
		Status:           "success",
		FinishedAt:       time.Now().UTC(),
		RTOSeconds:       15,
		SystemIdentifier: "1111111111",
		BackupLabel:      "20260902-000000F",
		ToolVersion:      "0.1.0",
	}

	setupDirWithEvidence := func(t *testing.T) (string, string) {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "drill.json")
		if err := recovery.WriteDrillState(p, oldState); err != nil {
			t.Fatalf("failed to setup initial evidence: %v", err)
		}
		return dir, p
	}

	t.Run("temp write failure preserves old evidence", func(t *testing.T) {
		_, p := setupDirWithEvidence(t)

		cleanup := recovery.SetFileWriterSeamForTest(&recovery.FileWriterSeam{
			CreateTempFn: func(dir, pattern string) (recovery.TempStateFile, error) {
				f, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				return &mockTempFile{File: f, writeErr: fmt.Errorf("injected disk write error")}, nil
			},
		})
		defer cleanup()

		err := recovery.WriteDrillState(p, newState)
		if err == nil {
			t.Fatalf("expected error on write failure")
		}

		// Verify old evidence remains intact
		insp := &recovery.DefaultInspector{StatePath: p}
		facts, inspectErr := insp.Inspect(context.Background())
		if inspectErr != nil || facts.LastDrill == nil {
			t.Fatalf("old evidence damaged: %v, facts=%+v", inspectErr, facts)
		}
		if facts.LastDrill.BackupLabel != oldState.BackupLabel {
			t.Errorf("expected old backup label %s, got %s", oldState.BackupLabel, facts.LastDrill.BackupLabel)
		}
	})

	t.Run("temp fsync failure preserves old evidence", func(t *testing.T) {
		_, p := setupDirWithEvidence(t)

		cleanup := recovery.SetFileWriterSeamForTest(&recovery.FileWriterSeam{
			CreateTempFn: func(dir, pattern string) (recovery.TempStateFile, error) {
				f, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				return &mockTempFile{File: f, syncErr: fmt.Errorf("injected temp fsync error")}, nil
			},
		})
		defer cleanup()

		err := recovery.WriteDrillState(p, newState)
		if err == nil {
			t.Fatalf("expected error on fsync failure")
		}

		insp := &recovery.DefaultInspector{StatePath: p}
		facts, inspectErr := insp.Inspect(context.Background())
		if inspectErr != nil || facts.LastDrill == nil {
			t.Fatalf("old evidence damaged: %v", inspectErr)
		}
		if facts.LastDrill.BackupLabel != oldState.BackupLabel {
			t.Errorf("expected old backup label %s, got %s", oldState.BackupLabel, facts.LastDrill.BackupLabel)
		}
	})

	t.Run("temp close failure preserves old evidence", func(t *testing.T) {
		_, p := setupDirWithEvidence(t)

		cleanup := recovery.SetFileWriterSeamForTest(&recovery.FileWriterSeam{
			CreateTempFn: func(dir, pattern string) (recovery.TempStateFile, error) {
				f, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				return &mockTempFile{File: f, closeErr: fmt.Errorf("injected temp close error")}, nil
			},
		})
		defer cleanup()

		err := recovery.WriteDrillState(p, newState)
		if err == nil {
			t.Fatalf("expected error on close failure")
		}

		insp := &recovery.DefaultInspector{StatePath: p}
		facts, inspectErr := insp.Inspect(context.Background())
		if inspectErr != nil || facts.LastDrill == nil {
			t.Fatalf("old evidence damaged: %v", inspectErr)
		}
		if facts.LastDrill.BackupLabel != oldState.BackupLabel {
			t.Errorf("expected old backup label %s, got %s", oldState.BackupLabel, facts.LastDrill.BackupLabel)
		}
	})

	t.Run("rename failure preserves old evidence", func(t *testing.T) {
		_, p := setupDirWithEvidence(t)

		cleanup := recovery.SetFileWriterSeamForTest(&recovery.FileWriterSeam{
			RenameFn: func(oldpath, newpath string) error {
				return fmt.Errorf("injected rename error")
			},
		})
		defer cleanup()

		err := recovery.WriteDrillState(p, newState)
		if err == nil {
			t.Fatalf("expected error on rename failure")
		}

		insp := &recovery.DefaultInspector{StatePath: p}
		facts, inspectErr := insp.Inspect(context.Background())
		if inspectErr != nil || facts.LastDrill == nil {
			t.Fatalf("old evidence damaged: %v", inspectErr)
		}
		if facts.LastDrill.BackupLabel != oldState.BackupLabel {
			t.Errorf("expected old backup label %s, got %s", oldState.BackupLabel, facts.LastDrill.BackupLabel)
		}
	})

	t.Run("post-publication sync failure preserves published evidence", func(t *testing.T) {
		_, p := setupDirWithEvidence(t)

		cleanup := recovery.SetFileWriterSeamForTest(&recovery.FileWriterSeam{
			SyncDirFn: func(dir string) error {
				return fmt.Errorf("injected directory sync error")
			},
		})
		defer cleanup()

		err := recovery.WriteDrillState(p, newState)
		if err != nil {
			t.Fatalf("post-publication sync error must not invalidate published state, got: %v", err)
		}

		// Newly published evidence must be readable and match new state
		insp := &recovery.DefaultInspector{StatePath: p}
		facts, inspectErr := insp.Inspect(context.Background())
		if inspectErr != nil || facts.LastDrill == nil {
			t.Fatalf("expected valid new evidence: %v", inspectErr)
		}
		if facts.LastDrill.BackupLabel != newState.BackupLabel {
			t.Errorf("expected new backup label %s, got %s", newState.BackupLabel, facts.LastDrill.BackupLabel)
		}
		if facts.LastDrill.RTOSeconds != newState.RTOSeconds {
			t.Errorf("expected new RTO %d, got %d", newState.RTOSeconds, facts.LastDrill.RTOSeconds)
		}
	})
}
