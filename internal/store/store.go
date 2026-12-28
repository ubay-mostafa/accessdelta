package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

const maxSnapshotBytes = 32 << 20 // 32 MiB cap to prevent DoS on oversized state files.

// DefaultDir returns the default snapshot storage directory.
func DefaultDir() (string, error) {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "accessdelta"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "accessdelta"), nil
}

// Save writes a snapshot atomically with owner-only (0600) permissions.
func Save(dir string, snap model.Snapshot) error {
	if !validID(snap.ID) {
		return fmt.Errorf("invalid snapshot id %q", snap.ID)
	}
	if snap.SchemaVersion == 0 {
		snap.SchemaVersion = model.SchemaVersion
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	data = append(data, '\n')

	// Write to a temp file in the same directory, then rename into place.
	tmp, err := os.CreateTemp(dir, ".tmp-snap-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set temp file mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	dest := filepath.Join(dir, snap.ID+".json")
	if err := os.Rename(tmpPath, dest); err != nil {
		return fmt.Errorf("commit snapshot: %w", err)
	}
	committed = true
	return nil
}

// Load reads and validates one snapshot JSON file by ID.
func Load(dir, id string) (model.Snapshot, error) {
	if !validID(id) {
		return model.Snapshot{}, fmt.Errorf("invalid snapshot id %q", id)
	}
	path := filepath.Join(dir, id+".json")

	info, err := os.Lstat(path)
	if err != nil {
		return model.Snapshot{}, err
	}
	if !info.Mode().IsRegular() {
		return model.Snapshot{}, fmt.Errorf("snapshot %q is not a regular file", id)
	}

	f, err := os.Open(path)
	if err != nil {
		return model.Snapshot{}, err
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil {
		return model.Snapshot{}, err
	}
	if !os.SameFile(info, fInfo) || !fInfo.Mode().IsRegular() {
		return model.Snapshot{}, fmt.Errorf("snapshot %q changed while loading", id)
	}
	if fInfo.Size() > maxSnapshotBytes {
		return model.Snapshot{}, fmt.Errorf("snapshot %q exceeds max size (%d bytes)", id, maxSnapshotBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	if err != nil {
		return model.Snapshot{}, err
	}
	if int64(len(data)) > maxSnapshotBytes {
		return model.Snapshot{}, fmt.Errorf("snapshot %q exceeds max size (%d bytes)", id, maxSnapshotBytes)
	}

	var snap model.Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return model.Snapshot{}, fmt.Errorf("parse snapshot %q: %w", id, err)
	}
	if snap.SchemaVersion != model.SchemaVersion {
		return model.Snapshot{}, fmt.Errorf("unsupported schema version %d (expected %d)", snap.SchemaVersion, model.SchemaVersion)
	}
	if snap.Files == nil {
		snap.Files = map[string]model.FileEntry{}
	}
	if snap.Items == nil {
		snap.Items = map[string]model.Item{}
	}
	return snap, nil
}

// List loads all snapshots in dir and returns them newest-first.
// A missing directory is not an error and returns an empty slice.
func List(dir string) ([]model.Snapshot, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.Snapshot{}, nil
		}
		return nil, fmt.Errorf("read state dir: %w", err)
	}

	snaps := make([]model.Snapshot, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		snap, err := Load(dir, id)
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, snap)
	}

	slices.SortFunc(snaps, func(a, b model.Snapshot) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	return snaps, nil
}

// validID allows only ASCII letters, digits, '-' and '_' (blocks ../ and separators).
func validID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
