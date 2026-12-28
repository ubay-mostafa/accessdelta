package risk

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ubay-mostafa/accessdelta/internal/diff"
	"github.com/ubay-mostafa/accessdelta/internal/model"
)

// Severity represents the deterministic risk rank of a finding.
type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Rank returns a sortable numeric score (higher is more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	default:
		return -1
	}
}

// ParseSeverity parses a CLI severity threshold string (case-insensitive).
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "INFO":
		return SeverityInfo, nil
	case "LOW":
		return SeverityLow, nil
	case "MEDIUM":
		return SeverityMedium, nil
	case "HIGH":
		return SeverityHigh, nil
	case "CRITICAL":
		return SeverityCritical, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected info, low, medium, high, or critical)", raw)
	}
}

// Finding is a risk-ranked change with transparent reasons and a manual remediation hint.
type Finding struct {
	Severity    Severity  `json:"severity"`
	Kind        diff.Kind `json:"kind"`
	Category    string    `json:"category"`
	Target      string    `json:"target"`
	Title       string    `json:"title"`
	Reasons     []string  `json:"reasons,omitempty"`
	Remediation string    `json:"remediation,omitempty"`
}

// Evaluate scores all file and item changes and returns them sorted highest-severity first.
func Evaluate(fileChanges []diff.Change, itemChanges []diff.ItemChange) []Finding {
	findings := make([]Finding, 0, len(fileChanges)+len(itemChanges))

	for _, c := range fileChanges {
		findings = append(findings, evalFileChange(c))
	}
	for _, c := range itemChanges {
		findings = append(findings, evalItemChange(c))
	}

	slices.SortFunc(findings, func(a, b Finding) int {
		if ra, rb := a.Severity.Rank(), b.Severity.Rank(); ra != rb {
			return rb - ra
		}
		if cmp := strings.Compare(string(a.Kind), string(b.Kind)); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Category, b.Category); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Target, b.Target)
	})
	return findings
}

// ShouldFail returns true if any finding meets or exceeds threshold.
func ShouldFail(findings []Finding, threshold Severity) bool {
	if threshold == "" {
		return false
	}
	minRank := threshold.Rank()
	for _, f := range findings {
		if f.Severity.Rank() >= minRank {
			return true
		}
	}
	return false
}

func evalFileChange(c diff.Change) Finding {
	sev := SeverityInfo
	var reasons []string

	bump := func(next Severity, reason string) {
		if reason != "" {
			reasons = append(reasons, reason)
		}
		if next.Rank() > sev.Rank() {
			sev = next
		}
	}

	sensitive := isSensitiveFile(c.Path)
	isShell := isShellFile(c.Path)
	isAuthKeys := strings.HasSuffix(filepath.ToSlash(strings.ToLower(c.Path)), "/.ssh/authorized_keys")
	isCloud := isCloudCredFile(c.Path)
	isSensitiveDir := isSensitiveDirPath(c.Path)

	switch c.Kind {
	case diff.KindAdded:
		if c.After == nil {
			bump(SeverityLow, "file added")
			break
		}
		switch {
		case c.After.IsSymlink && (sensitive || isShell || isTmpTarget(c.After.SymlinkTarget)):
			bump(SeverityCritical, "sensitive or temp-targeted symlink added")
		case c.After.IsSymlink:
			bump(SeverityHigh, "symlink added")
		case isAuthKeys:
			bump(SeverityCritical, "authorized_keys created")
		case isCloud || isShell || strings.HasSuffix(filepath.ToSlash(strings.ToLower(c.Path)), "/.ssh/config"):
			bump(SeverityMedium, "new access-related file")
		default:
			bump(SeverityLow, "new watched path")
		}
		if !c.After.IsSymlink {
			if bits, ok := parseMode(c.After.Mode); ok {
				if bits&0o6000 != 0 {
					bump(SeverityCritical, "created with setuid/setgid bit")
				}
				if bits&0o002 != 0 {
					bump(SeverityCritical, "created world-writable")
				}
			}
		}

	case diff.KindRemoved:
		switch {
		case isAuthKeys || strings.HasSuffix(filepath.ToSlash(strings.ToLower(c.Path)), "/.ssh/config") || isShell:
			bump(SeverityHigh, "access or startup file removed")
		case isCloud || isSensitiveDir:
			bump(SeverityMedium, "credential file or sensitive directory removed")
		default:
			bump(SeverityLow, "watched path removed")
		}

	case diff.KindModified:
		if c.Before == nil || c.After == nil {
			bump(SeverityMedium, "file modified")
			break
		}
		if c.SymlinkChanged {
			if c.After.IsSymlink && (sensitive || isShell || isTmpTarget(c.After.SymlinkTarget)) {
				bump(SeverityCritical, "replaced with symlink or pointed at temp path")
			} else {
				bump(SeverityHigh, "symlink state or target changed")
			}
		}
		if c.PermissionLoosened {
			beforeBits, bOK := parseMode(c.Before.Mode)
			afterBits, aOK := parseMode(c.After.Mode)
			if aOK && bOK && !c.After.IsSymlink {
				if afterBits&0o6000 != 0 && beforeBits&0o6000 == 0 {
					bump(SeverityCritical, fmt.Sprintf("setuid/setgid added (%s -> %s)", c.Before.Mode, c.After.Mode))
				} else if afterBits&0o002 != 0 && beforeBits&0o002 == 0 {
					bump(SeverityCritical, fmt.Sprintf("made world-writable (%s -> %s)", c.Before.Mode, c.After.Mode))
				} else if sensitive {
					bump(SeverityHigh, fmt.Sprintf("sensitive permissions loosened (%s -> %s)", c.Before.Mode, c.After.Mode))
				} else {
					bump(SeverityMedium, fmt.Sprintf("permissions loosened (%s -> %s)", c.Before.Mode, c.After.Mode))
				}
			} else if !c.After.IsSymlink {
				bump(SeverityMedium, fmt.Sprintf("permissions loosened (%s -> %s)", c.Before.Mode, c.After.Mode))
			}
		} else if c.ModeChanged && !c.ContentChanged && !c.SymlinkChanged {
			bump(SeverityInfo, fmt.Sprintf("permissions tightened (%s -> %s)", c.Before.Mode, c.After.Mode))
		}
		if c.ContentChanged && !c.SymlinkChanged {
			switch {
			case isAuthKeys:
				bump(SeverityHigh, "authorized_keys content changed")
			case isCloud || isShell || strings.HasSuffix(filepath.ToSlash(strings.ToLower(c.Path)), "/.ssh/config"):
				bump(SeverityMedium, "file content changed")
			default:
				bump(SeverityLow, "content changed")
			}
		}
	}

	return Finding{
		Severity:    sev,
		Kind:        c.Kind,
		Category:    "file",
		Target:      c.Path,
		Title:       fileTitle(c),
		Reasons:     reasons,
		Remediation: fileRemediation(c),
	}
}

func evalItemChange(c diff.ItemChange) Finding {
	if c.Kind == diff.KindRemoved && c.Before != nil {
		item := *c.Before
		sev, reason := removedItemSeverity(item)
		return Finding{
			Severity:    sev,
			Kind:        c.Kind,
			Category:    item.Category,
			Target:      c.Key,
			Title:       item.Summary,
			Reasons:     []string{reason},
			Remediation: itemRemediation(item),
		}
	}

	item := model.Item{}
	title := c.Key
	if c.After != nil {
		item = *c.After
		title = item.Summary
		if c.Kind == diff.KindModified && c.Before != nil {
			title = c.Before.Summary + " -> " + item.Summary
		}
	} else if c.Before != nil {
		item = *c.Before
		title = item.Summary
	}

	sev, reasons := addedOrModifiedItemSeverity(item)
	return Finding{
		Severity:    sev,
		Kind:        c.Kind,
		Category:    item.Category,
		Target:      c.Key,
		Title:       title,
		Reasons:     reasons,
		Remediation: itemRemediation(item),
	}
}

func addedOrModifiedItemSeverity(item model.Item) (Severity, []string) {
	flags := item.Flags
	switch {
	case hasAny(flags, "download_exec", "encoded_exec", "source_tmp"):
		return SeverityCritical, []string{"download/encoded/temp execution pattern"}
	case hasAny(flags, "agent_symlink", "external_target"):
		return SeverityCritical, []string{"redirects config or persistence to external target"}
	case hasAny(flags, "option:command", "exec_directive", "shadowed_alias"):
		return SeverityCritical, []string{"command execution or command hijack"}
	case hasAny(flags, "tmp_path", "insecure_http"):
		return SeverityCritical, []string{"temp-directory execution or cleartext remote HTTP"}
	case hasAny(flags, "unparsed_oversized", "scan_truncated"):
		return SeverityHigh, []string{"scanner blind spot (size/count limit exceeded)"}
	case hasAny(flags, "malformed_key", "malformed_cron", "malformed_config"):
		return SeverityHigh, []string{"malformed or unparseable entry"}
	}

	switch item.Category {
	case "ssh_key":
		return SeverityCritical, []string{"new or modified SSH authorized key"}
	case "ssh_config":
		if hasAny(flags, "forward_directive", "include_directive", "match_directive") {
			return SeverityHigh, []string{"risky SSH config directive"}
		}
		return SeverityMedium, []string{"SSH config directive changed"}
	case "shell_flag":
		if hasAny(flags, "sensitive_env") {
			return SeverityHigh, []string{"high-risk environment variable set in shell startup"}
		}
		return SeverityMedium, []string{"shell startup risk pattern"}
	case "cron":
		if hasAny(flags, "reboot") {
			return SeverityCritical, []string{"@reboot persistence entry"}
		}
		if hasAny(flags, "cron_job", "sensitive_env") {
			return SeverityHigh, []string{"scheduled persistence or sensitive cron env"}
		}
		return SeverityMedium, []string{"cron environment variable set"}
	case "systemd_unit":
		return SeverityHigh, []string{"systemd user persistence unit, override, or symlink"}
	case "agent_mcp":
		return SeverityHigh, []string{"MCP server added or changed"}
	case "agent_hook":
		return SeverityHigh, []string{"agent hook or command setting added or changed"}
	case "agent_env":
		if hasAny(flags, "sensitive_env") {
			return SeverityHigh, []string{"high-risk environment variable in agent config"}
		}
		return SeverityMedium, []string{"agent environment variable name changed"}
	case "agent_config":
		return SeverityHigh, []string{"agent config integrity issue"}
	default:
		return SeverityMedium, []string{"structured item changed"}
	}
}

func removedItemSeverity(item model.Item) (Severity, string) {
	if hasAny(item.Flags, "unparsed_oversized", "scan_truncated", "malformed_key", "malformed_cron", "malformed_config", "masked") {
		return SeverityInfo, "previous warning or mask removed"
	}
	switch item.Category {
	case "agent_hook":
		return SeverityHigh, "existing agent hook or command setting removed"
	case "shell_flag":
		return SeverityInfo, "flagged shell startup entry removed"
	default:
		return SeverityMedium, "existing access or persistence item removed"
	}
}

func fileTitle(c diff.Change) string {
	switch c.Kind {
	case diff.KindAdded:
		if c.After != nil && c.After.IsSymlink {
			return fmt.Sprintf("added symlink -> %s (mode %s)", c.After.SymlinkTarget, c.After.Mode)
		}
		if c.After != nil {
			return fmt.Sprintf("added (mode %s)", c.After.Mode)
		}
		return "added"
	case diff.KindRemoved:
		if c.Before != nil {
			return fmt.Sprintf("removed (was mode %s)", c.Before.Mode)
		}
		return "removed"
	default:
		var parts []string
		if c.ContentChanged {
			parts = append(parts, "content changed")
		}
		if c.PermissionLoosened && c.Before != nil && c.After != nil {
			parts = append(parts, fmt.Sprintf("permission loosened %s -> %s", c.Before.Mode, c.After.Mode))
		} else if c.ModeChanged && c.Before != nil && c.After != nil {
			parts = append(parts, fmt.Sprintf("mode %s -> %s", c.Before.Mode, c.After.Mode))
		}
		if c.SymlinkChanged {
			parts = append(parts, "symlink changed")
		}
		return strings.Join(parts, ", ")
	}
}

func fileRemediation(c diff.Change) string {
	if hasControlChars(c.Path) {
		return "inspect manually (path contains control characters)"
	}
	q := shellQuote(c.Path)
	p := filepath.ToSlash(strings.ToLower(c.Path))

	if c.Kind == diff.KindAdded {
		if c.After != nil && !c.After.IsSymlink {
			if bits, ok := parseMode(c.After.Mode); ok && bits&0o002 != 0 {
				clean := strings.TrimRight(c.Path, "/")
				switch {
				case isSensitiveDirPath(clean):
					return fmt.Sprintf("ls -la %s  # inspect first; remove if unauthorized, otherwise chmod 700 %s", q, q)
				case isSensitiveFile(clean):
					return fmt.Sprintf("ls -la %s  # inspect first; remove if unauthorized, otherwise chmod 600 %s", q, q)
				case isShellFile(clean):
					return fmt.Sprintf("ls -la %s  # inspect first; remove if unauthorized, otherwise chmod 644 %s", q, q)
				}
			}
		}
		return fmt.Sprintf("ls -la %s  # inspect; remove only if unauthorized", q)
	}
	if c.Kind == diff.KindRemoved {
		return fmt.Sprintf("verify removal of %s; restore from backup if unexpected", q)
	}
	if c.SymlinkChanged && c.After != nil && c.After.IsSymlink {
		return fmt.Sprintf("ls -la %s  # inspect symlink target; remove link if unauthorized", q)
	}
	if c.PermissionLoosened {
		switch {
		case strings.HasSuffix(p, "/.ssh") || isSensitiveDirPath(c.Path):
			return fmt.Sprintf("chmod 700 %s", q)
		case isSensitiveFile(c.Path):
			return fmt.Sprintf("chmod 600 %s", q)
		case isShellFile(c.Path):
			return fmt.Sprintf("chmod 644 %s", q)
		}
	}
	return fmt.Sprintf("inspect %s manually and restore from known-good backup if unauthorized", q)
}

func itemRemediation(item model.Item) string {
	switch item.Category {
	case "ssh_key":
		return "inspect ~/.ssh/authorized_keys and remove unauthorized key line matching the reported fingerprint"
	case "ssh_config":
		return "inspect ~/.ssh/config and remove unauthorized directive"
	case "shell_flag":
		return "inspect the flagged shell startup file (~/.bashrc, ~/.bash_profile, ~/.profile, ~/.zshrc, ~/.zshenv)"
	case "cron":
		return "crontab -l  # inspect entries; run 'crontab -e' to remove unauthorized lines"
	case "systemd_unit":
		return "ls -la ~/.config/systemd/user  # inspect the unit/drop-in/symlink before disabling it with systemctl --user"
	case "agent_mcp", "agent_hook", "agent_env", "agent_config":
		return "inspect the reported agent config file (e.g., ~/.claude/settings.json, ~/.cursor/hooks.json, ~/.gemini/config/hooks.json)"
	default:
		return "inspect the reported item manually"
	}
}

func isSensitiveFile(path string) bool {
	p := filepath.ToSlash(strings.ToLower(path))
	return strings.HasSuffix(p, "/.ssh/authorized_keys") ||
		strings.HasSuffix(p, "/.ssh/config") ||
		isCloudCredFile(path) ||
		isSensitiveDirPath(path)
}

func isSensitiveDirPath(path string) bool {
	p := filepath.ToSlash(strings.ToLower(path))
	return strings.HasSuffix(p, "/.ssh") ||
		strings.HasSuffix(p, "/.aws") ||
		strings.HasSuffix(p, "/.config/gcloud") ||
		strings.HasSuffix(p, "/.azure")
}

func isCloudCredFile(path string) bool {
	p := filepath.ToSlash(strings.ToLower(path))
	return strings.HasSuffix(p, "/.aws/credentials") ||
		strings.HasSuffix(p, "/.aws/config") ||
		strings.HasSuffix(p, "/.config/gcloud/application_default_credentials.json") ||
		strings.HasSuffix(p, "/.kube/config") ||
		strings.HasSuffix(p, "/.config/gh/hosts.yml")
}

func isShellFile(path string) bool {
	p := filepath.ToSlash(strings.ToLower(path))
	return strings.HasSuffix(p, "/.bashrc") ||
		strings.HasSuffix(p, "/.bash_profile") ||
		strings.HasSuffix(p, "/.profile") ||
		strings.HasSuffix(p, "/.zshrc") ||
		strings.HasSuffix(p, "/.zshenv")
}

func isTmpTarget(target string) bool {
	t := strings.ToLower(filepath.ToSlash(target))
	return strings.HasPrefix(t, "/tmp/") ||
		strings.HasPrefix(t, "/var/tmp/") ||
		strings.HasPrefix(t, "/dev/shm/")
}

func parseMode(mode string) (uint64, bool) {
	v, err := strconv.ParseUint(mode, 8, 32)
	return v, err == nil
}

func hasAny(flags []string, targets ...string) bool {
	for _, t := range targets {
		if slices.Contains(flags, t) {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
