package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

func TestFileCollectorCollectsMetadataAndHash(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}

	content := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest user@host\n")
	keyPath := filepath.Join(sshDir, "authorized_keys")
	if err := os.WriteFile(keyPath, content, 0o600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}

	sum := sha256.Sum256(content)
	wantHash := hex.EncodeToString(sum[:])

	var snap model.Snapshot
	c := FileCollector{Targets: []string{".ssh", ".ssh/authorized_keys", ".aws/credentials"}}
	if err := c.Collect(home, &snap); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	if len(snap.Files) != 2 {
		t.Fatalf("got %d entries, want 2 (missing file should be skipped)", len(snap.Files))
	}

	dirEntry, ok := snap.Files[sshDir]
	if !ok {
		t.Fatalf("missing .ssh directory entry")
	}
	if dirEntry.SHA256 != "" || dirEntry.IsSymlink {
		t.Errorf("unexpected directory entry: %+v", dirEntry)
	}

	keyEntry, ok := snap.Files[keyPath]
	if !ok {
		t.Fatalf("missing authorized_keys entry")
	}
	if keyEntry.SHA256 != wantHash {
		t.Errorf("SHA256 = %s, want %s", keyEntry.SHA256, wantHash)
	}
	if keyEntry.Size != int64(len(content)) {
		t.Errorf("Size = %d, want %d", keyEntry.Size, len(content))
	}
	if runtime.GOOS != "windows" && keyEntry.Mode != "0600" {
		t.Errorf("Mode = %s, want 0600", keyEntry.Mode)
	}
}

func TestFileCollectorDetectsSymlink(t *testing.T) {
	home := t.TempDir()
	outside := filepath.Join(home, "decoy.txt")
	if err := os.WriteFile(outside, []byte("secret-decoy"), 0o600); err != nil {
		t.Fatalf("write decoy: %v", err)
	}

	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	linkPath := filepath.Join(sshDir, "authorized_keys")
	if err := os.Symlink(outside, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("skipping symlink test on Windows without privilege: %v", err)
		}
		t.Fatalf("symlink failed: %v", err)
	}

	var snap model.Snapshot
	c := FileCollector{Targets: []string{".ssh/authorized_keys"}}
	if err := c.Collect(home, &snap); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	entry, ok := snap.Files[linkPath]
	if !ok {
		t.Fatalf("missing symlink entry")
	}
	if !entry.IsSymlink {
		t.Errorf("expected IsSymlink=true")
	}
	if entry.SymlinkTarget != outside {
		t.Errorf("SymlinkTarget = %q, want %q", entry.SymlinkTarget, outside)
	}
	if entry.SHA256 != "" {
		t.Errorf("expected empty SHA256 for symlink (must not follow), got %s", entry.SHA256)
	}
}
