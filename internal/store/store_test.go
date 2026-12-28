package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	want := model.Snapshot{
		ID:          "snap-001",
		Name:        "before-agent",
		CreatedAt:   now,
		ToolVersion: "0.0.1",
		Files: map[string]model.FileEntry{
			"/home/test/.ssh/authorized_keys": {
				Mode:   "0600",
				Size:   128,
				SHA256: "abc123",
			},
		},
	}

	if err := Save(dir, want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Verify file permissions on POSIX systems (Windows doesn't enforce 0600).
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(filepath.Join(dir, want.ID+".json"))
		if err != nil {
			t.Fatalf("Lstat failed: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("got file mode %#o, want 0600", got)
		}
	}

	got, err := Load(dir, want.ID)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got.SchemaVersion != model.SchemaVersion {
		t.Errorf("SchemaVersion = %d, want %d", got.SchemaVersion, model.SchemaVersion)
	}
	if got.ID != want.ID || got.Name != want.Name || got.ToolVersion != want.ToolVersion {
		t.Errorf("got metadata %+v, want %+v", got, want)
	}
	if !got.CreatedAt.Equal(want.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v", got.CreatedAt, want.CreatedAt)
	}
	entry, ok := got.Files["/home/test/.ssh/authorized_keys"]
	if !ok {
		t.Fatalf("missing expected file entry in snapshot")
	}
	if entry.Mode != "0600" || entry.Size != 128 || entry.SHA256 != "abc123" {
		t.Errorf("unexpected file entry: %+v", entry)
	}
}

func TestList(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does-not-exist-yet")

	snaps, err := List(dir)
	if err != nil {
		t.Fatalf("List on missing dir failed: %v", err)
	}
	if len(snaps) != 0 {
		t.Fatalf("got %d snapshots, want 0", len(snaps))
	}

	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	older := model.Snapshot{ID: "older", CreatedAt: base}
	newer := model.Snapshot{ID: "newer", CreatedAt: base.Add(time.Minute)}

	if err := Save(dir, older); err != nil {
		t.Fatalf("Save older failed: %v", err)
	}
	if err := Save(dir, newer); err != nil {
		t.Fatalf("Save newer failed: %v", err)
	}
	// Simulate an interrupted temp file; List should ignore non-.json files.
	if err := os.WriteFile(filepath.Join(dir, ".tmp-snap-leftover"), []byte("partial"), 0o600); err != nil {
		t.Fatalf("write temp file failed: %v", err)
	}

	snaps, err = List(dir)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("got %d snapshots, want 2", len(snaps))
	}
	if snaps[0].ID != "newer" || snaps[1].ID != "older" {
		t.Errorf("got order [%s, %s], want [newer, older]", snaps[0].ID, snaps[1].ID)
	}
}

func TestValidID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want bool
	}{
		{"alphanumeric and dash", "snap-001", true},
		{"underscore", "before_agent", true},
		{"empty", "", false},
		{"path traversal", "../evil", false},
		{"forward slash", "a/b", false},
		{"backslash", `a\b`, false},
		{"dot extension", "snap.json", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := validID(tc.id); got != tc.want {
				t.Errorf("validID(%q) = %v, want %v", tc.id, got, tc.want)
			}
		})
	}
}

func TestLoadRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(target, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatalf("write target failed: %v", err)
	}

	link := filepath.Join(dir, "evil.json")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("skipping symlink test on Windows without symlink privilege: %v", err)
		}
		t.Fatalf("symlink failed: %v", err)
	}

	if _, err := Load(dir, "evil"); err == nil {
		t.Fatal("expected Load to reject symlink, got nil error")
	}
}
