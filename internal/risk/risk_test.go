package risk

import (
	"slices"
	"strings"
	"testing"

	"github.com/ubay-mostafa/accessdelta/internal/diff"
	"github.com/ubay-mostafa/accessdelta/internal/model"
)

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
