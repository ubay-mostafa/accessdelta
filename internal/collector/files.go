package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

const maxHashBytes = 10 << 20 // 10 MiB cap to avoid hanging/DoS on oversized files.

// Collector gathers one category of redacted state into a Snapshot.
type Collector interface {
	Name() string
	Collect(home string, snap *model.Snapshot) error
}

// DefaultTargets are relative to the user's home directory.
// Directories like .config itself are excluded to avoid noisy mtime churn.
var DefaultTargets = []string{
	".ssh",
	".ssh/authorized_keys",
	".ssh/config",
	".aws",
	".aws/credentials",
	".aws/config",
	".config/gcloud",
	".config/gcloud/application_default_credentials.json",
	".azure",
	".kube/config",
	".config/gh/hosts.yml",
	".bashrc",
	".bash_profile",
	".profile",
	".zshrc",
	".zshenv",
}

// FileCollector captures mode bits, symlink targets, timestamps, and SHA-256 hashes.
type FileCollector struct {
	Targets []string
}

var _ Collector = FileCollector{}

func (c FileCollector) Name() string {
	return "files"
}

func (c FileCollector) Collect(home string, snap *model.Snapshot) error {
	if snap.Files == nil {
		snap.Files = map[string]model.FileEntry{}
	}

	targets := c.Targets
	if len(targets) == 0 {
		targets = DefaultTargets
	}

	for _, rel := range targets {
		abs := filepath.Join(home, filepath.FromSlash(rel))
		info, err := os.Lstat(abs)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("lstat %q: %w", abs, err)
		}

		entry := model.FileEntry{
			Mode:    formatMode(info.Mode()),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		}

		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(abs)
			if err != nil {
				return fmt.Errorf("readlink %q: %w", abs, err)
			}
			entry.IsSymlink = true
			entry.SymlinkTarget = target
		} else if info.Mode().IsRegular() {
			sum, err := hashFile(abs, info)
			if err != nil {
				return fmt.Errorf("hash %q: %w", abs, err)
			}
			entry.SHA256 = sum
		}

		snap.Files[abs] = entry
	}
	return nil
}

func hashFile(path string, lstatInfo os.FileInfo) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(lstatInfo, fInfo) || !fInfo.Mode().IsRegular() {
		return "", fmt.Errorf("file changed while scanning")
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxHashBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxHashBytes {
		return "", fmt.Errorf("file exceeds max hash size (%d bytes)", maxHashBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// formatMode includes setuid/setgid/sticky bits that Mode().Perm() omits.
func formatMode(m os.FileMode) string {
	bits := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		bits |= 0o1000
	}
	return fmt.Sprintf("%04o", bits)
}

var (
	errNotRegular = errors.New("not a regular file")
	errOversized  = errors.New("file exceeds max parse size")
)

func readRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, fInfo) || !fInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("file changed while scanning")
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errOversized
	}
	return data, nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
