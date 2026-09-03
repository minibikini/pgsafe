package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/minibikini/pgsafe/internal/restore"
)

func TestRestoreCmd_MissingTarget_JSON(t *testing.T) {
	// Reset flags
	restoreTarget = ""
	restoreJSON = true
	restoreBackup = ""
	restoreStanza = ""
	restorePort = 0

	var out bytes.Buffer
	restoreCmd.SetOut(&out)
	restoreCmd.SetErr(&out)

	err := restoreCmd.RunE(restoreCmd, []string{})
	if err == nil {
		t.Fatalf("expected error on missing target")
	}

	exitErr, ok := err.(ExitCodeError)
	if !ok {
		t.Fatalf("expected ExitCodeError, got: %T (%v)", err, err)
	}
	if exitErr.Code != 2 {
		t.Errorf("expected exit code 2, got: %d", exitErr.Code)
	}

	var report restore.RestoreReport
	if jsonErr := json.Unmarshal(out.Bytes(), &report); jsonErr != nil {
		t.Fatalf("expected valid JSON output on missing target, got: %v\nOutput:\n%s", jsonErr, out.String())
	}

	if report.Status != "failed" {
		t.Errorf("expected status failed, got %s", report.Status)
	}
	if report.Error == nil || report.Error.Code != "missing_target_path" {
		t.Errorf("expected missing_target_path error code, got: %+v", report.Error)
	}
}
