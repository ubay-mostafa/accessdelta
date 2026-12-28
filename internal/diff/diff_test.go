package diff

import (
	"testing"
	"time"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

func TestCompare(t *testing.T) {
	t1 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)

	before := model.Snapshot{
		Files: map[string]model.FileEntry{
			"/home/u/.bashrc":          {Mode: "0644", SHA256: "same", ModTime: t1},
			"/home/u/.ssh/config":      {Mode: "0600", SHA256: "oldhash", ModTime: t1},
			"/home/u/.ssh/id_old":      {Mode: "0600", SHA256: "removed", ModTime: t1},
			"/home/u/.aws/credentials": {Mode: "0600", SHA256: "creds", ModTime: t1},
			"/home/u/.profile":         {Mode: "0644", SHA256: "prof", ModTime: t1},
			"/home/u/.zshrc":           {Mode: "0644", SHA256: "zsh", ModTime: t1},
		},
	}

	after := model.Snapshot{
		Files: map[string]model.FileEntry{
			"/home/u/.bashrc":          {Mode: "0644", SHA256: "same", ModTime: t2}, // mtime-only touch
			"/home/u/.ssh/config":      {Mode: "0600", SHA256: "newhash", ModTime: t2},
			"/home/u/.ssh/new_key":     {Mode: "0600", SHA256: "added", ModTime: t2},
			"/home/u/.aws/credentials": {Mode: "0644", SHA256: "creds", ModTime: t2},
			"/home/u/.profile":         {Mode: "0600", SHA256: "prof", ModTime: t2},
			"/home/u/.zshrc":           {Mode: "0777", IsSymlink: true, SymlinkTarget: "/tmp/evil", ModTime: t2},
		},
	}

	got := Compare(before, after)
	if len(got) != 6 {
		t.Fatalf("got %d changes, want 5 (mtime-only .bashrc must be ignored): %+v", len(got), got)
	}

	byPath := make(map[string]Change, len(got))
	for _, c := range got {
		byPath[c.Path] = c
	}

	if c := byPath["/home/u/.ssh/new_key"]; c.Kind != KindAdded || c.Before != nil || c.After == nil {
		t.Errorf("unexpected added change: %+v", c)
	}
	if c := byPath["/home/u/.ssh/id_old"]; c.Kind != KindRemoved || c.After != nil || c.Before == nil {
		t.Errorf("unexpected removed change: %+v", c)
	}
	if c := byPath["/home/u/.ssh/config"]; c.Kind != KindModified || !c.ContentChanged || c.ModeChanged {
		t.Errorf("unexpected content change: %+v", c)
	}
	if c := byPath["/home/u/.aws/credentials"]; !c.ModeChanged || !c.PermissionLoosened || c.ContentChanged {
		t.Errorf("unexpected loosened change: %+v", c)
	}
	if c := byPath["/home/u/.profile"]; !c.ModeChanged || c.PermissionLoosened {
		t.Errorf("expected tightened mode with PermissionLoosened=false: %+v", c)
	}
	if c := byPath["/home/u/.zshrc"]; !c.SymlinkChanged || !c.PermissionLoosened {
		t.Errorf("unexpected symlink change: %+v", c)
	}
}

func TestIsPermissionLoosened(t *testing.T) {
	tests := []struct {
		name   string
		before string
		after  string
		want   bool
	}{
		{"group and world read added", "0600", "0644", true},
		{"tightened", "0644", "0600", false},
		{"world read added while group dropped", "0640", "0604", true},
		{"setuid added", "0755", "4755", true},
		{"unchanged", "0600", "0600", false},
		{"invalid input", "bad", "0644", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPermissionLoosened(tc.before, tc.after); got != tc.want {
				t.Errorf("isPermissionLoosened(%q, %q) = %v, want %v", tc.before, tc.after, got, tc.want)
			}
		})
	}
}
