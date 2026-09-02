package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

func AtomicWriteFile(path string, content string, perms os.FileMode, owner string, group string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create parent directory %s: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".tmp-pgsafe-*")
	if err != nil {
		return fmt.Errorf("failed to create temporary file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpPath) // Cleanup if not renamed
	}()

	if _, err := tmpFile.WriteString(content); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write content to %s: %w", tmpPath, err)
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync temporary file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temporary file %s: %w", tmpPath, err)
	}

	if err := os.Chmod(tmpPath, perms); err != nil {
		return fmt.Errorf("failed to chmod %s to %v: %w", tmpPath, perms, err)
	}

	if owner != "" || group != "" {
		uid := -1
		gid := -1
		if owner != "" {
			if u, err := user.Lookup(owner); err == nil {
				if parsedUID, err := strconv.Atoi(u.Uid); err == nil {
					uid = parsedUID
				}
			}
		}
		if group != "" {
			if g, err := user.LookupGroup(group); err == nil {
				if parsedGID, err := strconv.Atoi(g.Gid); err == nil {
					gid = parsedGID
				}
			}
		}
		if uid != -1 || gid != -1 {
			if os.Geteuid() == 0 {
				if err := os.Chown(tmpPath, uid, gid); err != nil {
					return fmt.Errorf("failed to chown %s to %s:%s: %w", tmpPath, owner, group, err)
				}
			}
		}
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to rename %s to %s: %w", tmpPath, path, err)
	}

	// fsync parent directory to guarantee metadata persistence
	if parentDir, err := os.Open(dir); err == nil {
		_ = parentDir.Sync()
		_ = parentDir.Close()
	}

	return nil
}

func HashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func ReadFileHash(path string) (string, bool, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	return HashString(string(content)), true, nil
}
