package recovery

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/minibikini/pgsafe/internal/domain"
)

const (
	DefaultDrillStatePath     = "/var/lib/pgsafe/drill.json"
	CurrentDrillSchemaVersion = 1
	ProductionDirPerm         = os.FileMode(0755)
	ProductionFilePerm        = os.FileMode(0644)
)

var ProductionAncestorPaths = []string{"/", "/var", "/var/lib"}

type StoredDrillState struct {
	SchemaVersion    int       `json:"schema_version"`
	Status           string    `json:"status"`
	FinishedAt       time.Time `json:"finished_at"`
	RTOSeconds       int64     `json:"rto_seconds"`
	SystemIdentifier string    `json:"system_identifier,omitempty"`
	BackupLabel      string    `json:"backup_label,omitempty"`
	ToolVersion      string    `json:"tool_version,omitempty"`
}

type Inspector interface {
	Inspect(ctx context.Context) (domain.RecoveryFacts, error)
}

type DefaultInspector struct {
	StatePath             string
	StrictFilesystemCheck bool
	ExpectedUID           uint32
	ExpectedGID           uint32
	AncestorsOverride     []string
}

func NewInspector() *DefaultInspector {
	return &DefaultInspector{
		StatePath: DefaultDrillStatePath,
	}
}

// CheckEvidenceTrustChain validates metadata trust for the complete ancestor chain and evidence objects.
// Fail closed if metadata is unreadable, not regular/dir, symlink, or has untrusted owner/mode.
func CheckEvidenceTrustChain(ancestors []string, dir string, file string, expectedUID, expectedGID uint32, exactDirPerm, exactFilePerm os.FileMode) error {
	for _, a := range ancestors {
		fi, err := os.Lstat(a)
		if err != nil {
			return fmt.Errorf("ancestor %s lstat failed: %w", a, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("ancestor %s is a symlink (untrusted)", a)
		}
		if !fi.IsDir() {
			return fmt.Errorf("ancestor %s is not a regular directory", a)
		}
		sys, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("ancestor %s stat metadata unverifiable", a)
		}
		if sys.Uid != expectedUID {
			return fmt.Errorf("ancestor %s untrusted owner UID %d (expected %d)", a, sys.Uid, expectedUID)
		}
		if sys.Gid != expectedGID {
			return fmt.Errorf("ancestor %s untrusted owner GID %d (expected %d)", a, sys.Gid, expectedGID)
		}
		if fi.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("ancestor %s is group- or world-writable (%04o)", a, fi.Mode().Perm())
		}
	}

	if dir != "" {
		fi, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("directory %s lstat failed: %w", dir, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("directory %s is a symlink (untrusted)", dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("directory %s is not a regular directory", dir)
		}
		sys, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("directory %s stat metadata unverifiable", dir)
		}
		if sys.Uid != expectedUID {
			return fmt.Errorf("directory %s untrusted owner UID %d (expected %d)", dir, sys.Uid, expectedUID)
		}
		if sys.Gid != expectedGID {
			return fmt.Errorf("directory %s untrusted owner GID %d (expected %d)", dir, sys.Gid, expectedGID)
		}
		if exactDirPerm != 0 && fi.Mode().Perm() != exactDirPerm {
			return fmt.Errorf("directory %s has mode %04o (expected exact %04o)", dir, fi.Mode().Perm(), exactDirPerm)
		}
	}

	if file != "" {
		fi, err := os.Lstat(file)
		if err != nil {
			return fmt.Errorf("file %s lstat failed: %w", file, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("file %s is a symlink (untrusted)", file)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("file %s is not a regular file", file)
		}
		sys, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("file %s stat metadata unverifiable", file)
		}
		if sys.Uid != expectedUID {
			return fmt.Errorf("file %s untrusted owner UID %d (expected %d)", file, sys.Uid, expectedUID)
		}
		if sys.Gid != expectedGID {
			return fmt.Errorf("file %s untrusted owner GID %d (expected %d)", file, sys.Gid, expectedGID)
		}
		if exactFilePerm != 0 && fi.Mode().Perm() != exactFilePerm {
			return fmt.Errorf("file %s has mode %04o (expected exact %04o)", file, fi.Mode().Perm(), exactFilePerm)
		}
	}

	return nil
}

func (d *DefaultInspector) Inspect(ctx context.Context) (domain.RecoveryFacts, error) {
	statePath := d.StatePath
	if statePath == "" {
		statePath = DefaultDrillStatePath
	}

	isProduction := (statePath == DefaultDrillStatePath)
	performTrustCheck := d.StrictFilesystemCheck || isProduction
	if performTrustCheck {
		dir := filepath.Dir(statePath)
		// Check if file or dir exists; if not exist, return nil facts
		if _, err := os.Lstat(dir); err != nil {
			if os.IsNotExist(err) {
				return domain.RecoveryFacts{LastDrill: nil}, nil
			}
			return domain.RecoveryFacts{
				InspectionError: fmt.Sprintf("state directory lstat failed: %v", err),
			}, nil
		}

		if _, err := os.Lstat(statePath); err != nil {
			if os.IsNotExist(err) {
				return domain.RecoveryFacts{LastDrill: nil}, nil
			}
			return domain.RecoveryFacts{
				InspectionError: fmt.Sprintf("state file lstat failed: %v", err),
			}, nil
		}

		var ancestors []string
		expectedUID := d.ExpectedUID
		expectedGID := d.ExpectedGID
		if isProduction {
			ancestors = ProductionAncestorPaths
			expectedUID = 0
			expectedGID = 0
		} else {
			ancestors = d.AncestorsOverride
		}

		if err := CheckEvidenceTrustChain(ancestors, dir, statePath, expectedUID, expectedGID, ProductionDirPerm, ProductionFilePerm); err != nil {
			return domain.RecoveryFacts{
				InspectionError: fmt.Sprintf("untrusted evidence trust chain: %v", err),
			}, nil
		}
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return domain.RecoveryFacts{LastDrill: nil}, nil
		}
		return domain.RecoveryFacts{
			InspectionError: err.Error(),
		}, nil
	}

	if len(strings.TrimSpace(string(data))) == 0 {
		return domain.RecoveryFacts{
			InspectionError: "drill state file is empty",
		}, nil
	}

	var state StoredDrillState
	if err := json.Unmarshal(data, &state); err != nil {
		return domain.RecoveryFacts{
			InspectionError: fmt.Sprintf("corrupt drill state JSON: %v", err),
		}, nil
	}

	if state.SchemaVersion != CurrentDrillSchemaVersion {
		return domain.RecoveryFacts{
			InspectionError: fmt.Sprintf("unsupported drill state schema_version %d (expected %d)", state.SchemaVersion, CurrentDrillSchemaVersion),
		}, nil
	}

	if state.Status != "success" {
		return domain.RecoveryFacts{
			InspectionError: fmt.Sprintf("invalid drill status %q (expected %q)", state.Status, "success"),
		}, nil
	}

	if state.FinishedAt.IsZero() {
		return domain.RecoveryFacts{
			InspectionError: "drill finished_at timestamp is zero",
		}, nil
	}

	// Reject future timestamps with small tolerance for clock skew
	if state.FinishedAt.After(time.Now().UTC().Add(2 * time.Minute)) {
		return domain.RecoveryFacts{
			InspectionError: fmt.Sprintf("drill finished_at %s is materially in the future", state.FinishedAt.Format(time.RFC3339)),
		}, nil
	}

	if state.SystemIdentifier == "" {
		return domain.RecoveryFacts{
			InspectionError: "drill system_identifier is empty",
		}, nil
	}

	if _, numErr := strconv.ParseUint(state.SystemIdentifier, 10, 64); numErr != nil {
		return domain.RecoveryFacts{
			InspectionError: fmt.Sprintf("drill system_identifier %q is not a valid 64-bit integer: %v", state.SystemIdentifier, numErr),
		}, nil
	}

	if state.BackupLabel == "" {
		return domain.RecoveryFacts{
			InspectionError: "drill backup_label is empty",
		}, nil
	}

	if state.ToolVersion == "" {
		return domain.RecoveryFacts{
			InspectionError: "drill tool_version is empty",
		}, nil
	}

	if state.RTOSeconds <= 0 {
		return domain.RecoveryFacts{
			InspectionError: fmt.Sprintf("invalid drill rto_seconds %d (expected > 0)", state.RTOSeconds),
		}, nil
	}

	return domain.RecoveryFacts{
		LastDrill: &domain.DrillFacts{
			SchemaVersion:    state.SchemaVersion,
			Status:           state.Status,
			FinishedAt:       state.FinishedAt,
			RTOSeconds:       state.RTOSeconds,
			SystemIdentifier: state.SystemIdentifier,
			BackupLabel:      state.BackupLabel,
			ToolVersion:      state.ToolVersion,
		},
	}, nil
}


type TempStateFile interface {
	Chmod(mode os.FileMode) error
	Write(p []byte) (n int, err error)
	Sync() error
	Close() error
	Name() string
}

type FileWriterSeam struct {
	CreateTempFn func(dir, pattern string) (TempStateFile, error)
	RenameFn     func(oldpath, newpath string) error
	SyncDirFn    func(dir string) error
}

var writerSeamHook *FileWriterSeam

// SetFileWriterSeamForTest configures filesystem injection hooks for unit testing failure modes.
func SetFileWriterSeamForTest(seam *FileWriterSeam) func() {
	writerSeamHook = seam
	return func() {
		writerSeamHook = nil
	}
}

// WriteDrillState atomically writes drill evidence to disk with publication commit semantics.
// Publication Commit Contract:
// 1. Temp file preparation, write, chmod 0644, fsync, and close occur prior to publication.
// 2. Atomic rename is the single Publication Commit Point.
// 3. Post-publication directory sync reinforces durability across immediate power-loss;
//    semantic publication has already succeeded and is not invalidated.
func WriteDrillState(path string, state StoredDrillState) error {
	dir := filepath.Dir(path)
	isDefaultProduction := (path == DefaultDrillStatePath)

	if isDefaultProduction {
		if os.Geteuid() != 0 {
			return fmt.Errorf("root privileges required for writing production recovery evidence to %s", path)
		}

		// Verify complete ancestor hierarchy before mutation
		if err := CheckEvidenceTrustChain(ProductionAncestorPaths, "", "", 0, 0, 0, 0); err != nil {
			return fmt.Errorf("pre-mutation ancestor chain trust check failed: %w", err)
		}

		// If /var/lib/pgsafe exists, inspect it; if not, create it
		if _, err := os.Lstat(dir); err == nil {
			if err := CheckEvidenceTrustChain(nil, dir, "", 0, 0, ProductionDirPerm, 0); err != nil {
				return fmt.Errorf("existing state directory untrusted: %w", err)
			}
		} else if os.IsNotExist(err) {
			if err := os.Mkdir(dir, 0755); err != nil {
				return fmt.Errorf("failed to create directory %s: %w", dir, err)
			}
			if err := os.Chmod(dir, ProductionDirPerm); err != nil {
				return fmt.Errorf("failed to chmod directory %s to %04o: %w", dir, ProductionDirPerm, err)
			}
			if err := CheckEvidenceTrustChain(nil, dir, "", 0, 0, ProductionDirPerm, 0); err != nil {
				return fmt.Errorf("created state directory untrusted: %w", err)
			}
		} else {
			return fmt.Errorf("failed to inspect state directory %s: %w", dir, err)
		}

		// Target file if existing must not be symlink
		if targetFI, err := os.Lstat(path); err == nil {
			if targetFI.Mode()&os.ModeSymlink != 0 || !targetFI.Mode().IsRegular() {
				return fmt.Errorf("target evidence path %s is symlink or non-regular object", path)
			}
		}
	} else {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create state directory %s: %w", dir, err)
		}
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal drill state: %w", err)
	}
	data = append(data, '\n')

	createTemp := func(d, p string) (TempStateFile, error) {
		return os.CreateTemp(d, p)
	}
	rename := os.Rename
	syncDir := func(d string) error {
		dirFile, err := os.Open(d)
		if err != nil {
			return err
		}
		defer func() { _ = dirFile.Close() }()
		return dirFile.Sync()
	}

	if writerSeamHook != nil {
		if writerSeamHook.CreateTempFn != nil {
			createTemp = writerSeamHook.CreateTempFn
		}
		if writerSeamHook.RenameFn != nil {
			rename = writerSeamHook.RenameFn
		}
		if writerSeamHook.SyncDirFn != nil {
			syncDir = writerSeamHook.SyncDirFn
		}
	}

	tmpFile, err := createTemp(dir, "drill-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp file in %s: %w", dir, err)
	}
	tmpName := tmpFile.Name()
	var committed bool
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmpFile.Chmod(ProductionFilePerm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to chmod temp state file: %w", err)
	}

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write drill state: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to fsync temp drill state: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temp drill state: %w", err)
	}

	// Atomic publication commit point
	if err := rename(tmpName, path); err != nil {
		return fmt.Errorf("failed to atomically publish drill state to %s: %w", path, err)
	}
	committed = true

	// Post-publication durability reinforcement (directory fsync)
	_ = syncDir(dir)

	return nil
}
