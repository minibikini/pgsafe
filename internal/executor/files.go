package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// ChownFunc and lookup functions allow injecting custom behavior for testing outside of root environments.
var (
	ChownFunc = os.Chown
	LookupUID = func(name string) (int, error) {
		if os.Geteuid() != 0 {
			return os.Getuid(), nil
		}
		u, err := user.Lookup(name)
		if err != nil {
			return -1, err
		}
		return strconv.Atoi(u.Uid)
	}
	LookupGID = func(name string) (int, error) {
		if os.Geteuid() != 0 {
			return os.Getgid(), nil
		}
		g, err := user.LookupGroup(name)
		if err != nil {
			return -1, err
		}
		return strconv.Atoi(g.Gid)
	}
)

type FileSnapshot struct {
	Exists  bool
	Content []byte
	Mode    os.FileMode
	UID     int
	GID     int
}

func SnapshotFile(path string) (FileSnapshot, error) {
	// Open using O_RDONLY | O_CLOEXEC | O_NOFOLLOW to avoid TOCTOU and reject symlinks
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return FileSnapshot{Exists: false, UID: -1, GID: -1}, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return FileSnapshot{}, fmt.Errorf("cannot snapshot %s: symlinks are not permitted for managed configuration files", path)
		}
		return FileSnapshot{}, fmt.Errorf("failed opening file %s for snapshot: %w", path, err)
	}

	f := os.NewFile(uintptr(fd), path)
	defer func() {
		_ = f.Close()
	}()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return FileSnapshot{}, fmt.Errorf("failed to fstat %s: %w", path, err)
	}

	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return FileSnapshot{}, fmt.Errorf("cannot snapshot %s: not a regular file", path)
	}

	content, err := io.ReadAll(f)
	if err != nil {
		return FileSnapshot{}, fmt.Errorf("failed reading file %s from descriptor: %w", path, err)
	}

	return FileSnapshot{
		Exists:  true,
		Content: content,
		Mode:    os.FileMode(st.Mode),
		UID:     int(st.Uid),
		GID:     int(st.Gid),
	}, nil
}

func RestoreSnapshot(path string, snapshot FileSnapshot) error {
	if !snapshot.Exists {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove candidate file %s: %w", path, err)
		}
		return nil
	}

	return AtomicWriteFileRaw(path, string(snapshot.Content), snapshot.Mode.Perm(), snapshot.UID, snapshot.GID)
}

func AtomicWriteFile(path string, content string, perms os.FileMode, owner string, group string) error {
	uid := -1
	gid := -1
	if owner != "" {
		parsedUID, err := LookupUID(owner)
		if err != nil {
			return fmt.Errorf("failed looking up owner %s: %w", owner, err)
		}
		uid = parsedUID
	}
	if group != "" {
		parsedGID, err := LookupGID(group)
		if err != nil {
			return fmt.Errorf("failed looking up group %s: %w", group, err)
		}
		gid = parsedGID
	}

	return AtomicWriteFileRaw(path, content, perms, uid, gid)
}

func AtomicWriteFileRaw(path string, content string, perms os.FileMode, uid int, gid int) error {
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

	if uid != -1 || gid != -1 {
		if err := ChownFunc(tmpPath, uid, gid); err != nil {
			return fmt.Errorf("failed to chown %s to uid %d gid %d: %w", tmpPath, uid, gid, err)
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
