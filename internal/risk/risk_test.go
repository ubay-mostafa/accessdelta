package risk

import (
	"slices"
	"strings"
	"testing"

	"github.com/ubay-mostafa/accessdelta/internal/diff"
	"github.com/ubay-mostafa/accessdelta/internal/model"
)

func TestAddedWorldWritableRemediation(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		mode    string
		symlink bool
		want    []string
		notWant string
	}{
		{
			name: "sensitive file suggests chmod 600",
			path: "/home/u/.ssh/authorized_keys",
			mode: "0666",
			want: []string{"ls -la", "inspect first", "chmod 600 '/home/u/.ssh/authorized_keys'"},
		},
		{
			name:    "sensitive directory suggests chmod 700",
			path:    "/home/u/.ssh",
			mode:    "0777",
			want:    []string{"inspect first", "chmod 700 '/home/u/.ssh'"},
			notWant: "chmod 600",
		},
		{
			name:    "sensitive directory with trailing slash suggests chmod 700",
			path:    "/home/u/.aws/",
			mode:    "0777",
			want:    []string{"chmod 700 '/home/u/.aws/'"},
			notWant: "chmod 600",
		},
		{
			name:    "shell startup file suggests chmod 644",
			path:    "/home/u/.bashrc",
			mode:    "0666",
			want:    []string{"inspect first", "chmod 644 '/home/u/.bashrc'"},
			notWant: "chmod 600",
		},
		{
			name:    "tight added sensitive file keeps plain inspect hint",
			path:    "/home/u/.ssh/authorized_keys",
			mode:    "0600",
			want:    []string{"ls -la '/home/u/.ssh/authorized_keys'  # inspect; remove only if unauthorized"},
			notWant: "chmod",
		},
		{
			name:    "world-writable symlink keeps plain inspect hint",
			path:    "/home/u/.ssh/config",
			mode:    "0777",
			symlink: true,
			want:    []string{"ls -la '/home/u/.ssh/config'"},
			notWant: "chmod",
		},
		{
			name:    "world-writable ordinary file keeps plain inspect hint",
			path:    "/home/u/notes.txt",
			mode:    "0666",
			want:    []string{"ls -la '/home/u/notes.txt'"},
			notWant: "chmod",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := diff.Change{
				Path:  tc.path,
				Kind:  diff.KindAdded,
				After: &model.FileEntry{Mode: tc.mode, IsSymlink: tc.symlink},
			}
			rem := fileRemediation(c)
			for _, want := range tc.want {
				if !strings.Contains(rem, want) {
					t.Errorf("remediation = %q, want substring %q", rem, want)
				}
			}
			if tc.notWant != "" && strings.Contains(rem, tc.notWant) {
				t.Errorf("remediation = %q, did not want substring %q", rem, tc.notWant)
			}
		})
	}
}

func TestEvaluateRankingAndRemediation(t *testing.T) {
	fileChanges := []diff.Change{
		{
			Path:               "/home/u/.ssh/authorized_keys",
			Kind:               diff.KindModified,
			Before:             &model.FileEntry{Mode: "0600", SHA256: "a"},
			After:              &model.FileEntry{Mode: "0666", SHA256: "a"},
			ModeChanged:        true,
			PermissionLoosened: true,
		},
		{
			Path:        "/home/u/.bashrc",
			Kind:        diff.KindModified,
			Before:      &model.FileEntry{Mode: "0644", SHA256: "a"},
			After:       &model.FileEntry{Mode: "0600", SHA256: "a"},
			ModeChanged: true,
		},
		{
			Path:  "/home/u/.ssh/$(id)'test",
			Kind:  diff.KindAdded,
			After: &model.FileEntry{Mode: "0600"},
		},
		{
			Path:  "/home/u/.ssh/config",
			Kind:  diff.KindAdded,
			After: &model.FileEntry{Mode: "0777", IsSymlink: true, SymlinkTarget: "/tmp/evil"},
		},
	}

	itemChanges := []diff.ItemChange{
		{
			Key:   "ssh_key:1",
			Kind:  diff.KindAdded,
			After: &model.Item{Category: "ssh_key", Summary: "ssh-ed25519 SHA256:xyz"},
		},
		{
			Key:    "agent_hook:1",
			Kind:   diff.KindRemoved,
			Before: &model.Item{Category: "agent_hook", Summary: "claude PreToolUse hook"},
		},
		{
			Key:   "shell:oversized",
			Kind:  diff.KindAdded,
			After: &model.Item{Category: "shell_flag", Summary: ".bashrc exceeds parse limit", Flags: []string{"unparsed_oversized"}},
		},
		{
			Key:   "agent_mcp:1",
			Kind:  diff.KindAdded,
			After: &model.Item{Category: "agent_mcp", Summary: "claude mcp helper", Flags: []string{"agent_mcp"}},
		},
	}

	findings := Evaluate(fileChanges, itemChanges)
	if len(findings) != 8 {
		t.Fatalf("got %d findings, want 8", len(findings))
	}

	// Must be strictly non-increasing by severity rank.
	for i := 1; i < len(findings); i++ {
		if findings[i].Severity.Rank() > findings[i-1].Severity.Rank() {
			t.Errorf("findings out of order at %d: %s after %s", i, findings[i].Severity, findings[i-1].Severity)
		}
	}

	byTarget := map[string]Finding{}
	for _, f := range findings {
		byTarget[f.Target] = f
	}

	if got := byTarget["/home/u/.ssh/authorized_keys"].Severity; got != SeverityCritical {
		t.Errorf("world-writable authorized_keys = %s, want CRITICAL", got)
	}
	if got := byTarget["/home/u/.ssh/config"]; got.Severity != SeverityCritical || !slices.Contains(got.Reasons, "sensitive or temp-targeted symlink added") {
		t.Errorf("symlink .ssh/config = %+v, want CRITICAL symlink finding", got)
	}
	if got := byTarget["/home/u/.bashrc"].Severity; got != SeverityInfo {
		t.Errorf("tightened .bashrc = %s, want INFO", got)
	}
	if got := byTarget["ssh_key:1"].Severity; got != SeverityCritical {
		t.Errorf("added ssh_key = %s, want CRITICAL", got)
	}
	if got := byTarget["agent_hook:1"].Severity; got != SeverityHigh {
		t.Errorf("removed agent_hook = %s, want HIGH", got)
	}
	if got := byTarget["shell:oversized"].Severity; got != SeverityHigh {
		t.Errorf("oversized shell = %s, want HIGH", got)
	}
	if got := byTarget["agent_mcp:1"].Severity; got != SeverityHigh {
		t.Errorf("added agent_mcp = %s, want HIGH", got)
	}

	rem := byTarget["/home/u/.ssh/$(id)'test"].Remediation
	if !strings.Contains(rem, `'/home/u/.ssh/$(id)'\''test'`) {
		t.Errorf("expected shell-safe single-quoted path in remediation, got %q", rem)
	}

	if !ShouldFail(findings, SeverityCritical) {
		t.Error("expected ShouldFail(CRITICAL) = true")
	}
	infoOnly := []Finding{{Severity: SeverityInfo}}
	if ShouldFail(infoOnly, SeverityMedium) {
		t.Error("expected ShouldFail(MEDIUM) = false for INFO-only finding")
	}
}
