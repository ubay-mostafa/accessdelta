package collector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

var defaultShellFiles = []string{
	".bashrc",
	".bash_profile",
	".profile",
	".zshrc",
	".zshenv",
}

var (
	reDownloadExec = regexp.MustCompile(`(?i)(\b(curl|wget)\b.*\|\s*(/[\w./-]*/)?(sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b|\beval\s+.*(\$\(|` + "`" + `)\s*(curl|wget)\b|<\(\s*(curl|wget)\b)`)
	reEncodedExec  = regexp.MustCompile(`(?i)\bbase64\b.*(-d|--decode)\b.*(\|\s*(/[\w./-]*/)?(sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b)|\beval\s+.*\bbase64\b.*(-d|--decode)\b`)
	rePathMod      = regexp.MustCompile(`(^|[;&|]\s*)(export\s+)?PATH\s*=`)
	reShadowAlias  = regexp.MustCompile(`(^|[;&|]\s*)(?:alias\s+(sudo|su|ssh|scp|git|gpg|curl|wget|aws|gcloud|az|kubectl)\s*=|function\s+(sudo|su|ssh|scp|git|gpg|curl|wget|aws|gcloud|az|kubectl)\b|(sudo|su|ssh|scp|git|gpg|curl|wget|aws|gcloud|az|kubectl)\s*\(\s*\))`)
	reSensitiveEnv = regexp.MustCompile(`(^|[;&|]\s*)(?:export\s+)?(LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|PYTHONPATH|PROMPT_COMMAND|BASH_ENV|ENV|ZDOTDIR|NODE_OPTIONS|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|SSH_AUTH_SOCK)\s*=`)
	reSourceTmp    = regexp.MustCompile(`(?i)(^|[;&|]\s*)(source|\.)\s+["']?(/tmp/|/var/tmp/|/dev/shm/)`)
)

// ShellCollector scans shell startup files for persistence/hijack patterns without storing raw lines or values.
type ShellCollector struct {
	Files []string
}

var _ Collector = ShellCollector{}

func (ShellCollector) Name() string {
	return "shell"
}

func (c ShellCollector) Collect(home string, snap *model.Snapshot) error {
	if snap.Items == nil {
		snap.Items = map[string]model.Item{}
	}

	files := c.Files
	if len(files) == 0 {
		files = defaultShellFiles
	}

	for _, rel := range files {
		abs := filepath.Join(home, filepath.FromSlash(rel))
		data, err := readRegularFile(abs, maxTextBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, errNotRegular) {
				continue
			}
			if errors.Is(err, errOversized) {
				snap.Items["shell:"+rel+":oversized"] = model.Item{
					Category: "shell_flag",
					Summary:  fmt.Sprintf("%s exceeds parse limit", rel),
					Flags:    []string{"unparsed_oversized"},
				}
				continue
			}
			return fmt.Errorf("read %q: %w", abs, err)
		}

		for _, line := range joinContinuations(string(data)) {
			recordShellFlags(rel, line, snap.Items)
		}
	}
	return nil
}

func recordShellFlags(rel, line string, items map[string]model.Item) {
	lineHash := sha256Hex(line)
	short := lineHash[:12]

	if reDownloadExec.MatchString(line) {
		items["shell:"+rel+":download_exec:"+short] = model.Item{
			Category: "shell_flag",
			Summary:  fmt.Sprintf("download piped/eval'd to shell in %s", rel),
			SHA256:   lineHash,
			Flags:    []string{"download_exec"},
		}
	}
	if reEncodedExec.MatchString(line) {
		items["shell:"+rel+":encoded_exec:"+short] = model.Item{
			Category: "shell_flag",
			Summary:  fmt.Sprintf("base64-decoded execution in %s", rel),
			SHA256:   lineHash,
			Flags:    []string{"encoded_exec"},
		}
	}
	if rePathMod.MatchString(line) {
		items["shell:"+rel+":path_modified:"+short] = model.Item{
			Category: "shell_flag",
			Summary:  fmt.Sprintf("PATH modified in %s", rel),
			SHA256:   lineHash,
			Flags:    []string{"path_modified"},
		}
	}
	if m := reShadowAlias.FindStringSubmatch(line); m != nil {
		cmd := firstNonEmpty(m[2], m[3], m[4])
		items["shell:"+rel+":shadowed_alias:"+short] = model.Item{
			Category: "shell_flag",
			Summary:  fmt.Sprintf("alias/function shadows %s in %s", cmd, rel),
			SHA256:   lineHash,
			Flags:    []string{"shadowed_alias"},
		}
	}
	if m := reSensitiveEnv.FindStringSubmatch(line); m != nil {
		items["shell:"+rel+":sensitive_env:"+short] = model.Item{
			Category: "shell_flag",
			Summary:  fmt.Sprintf("%s set in %s", m[2], rel),
			SHA256:   lineHash,
			Flags:    []string{"sensitive_env"},
		}
	}
	if reSourceTmp.MatchString(line) {
		items["shell:"+rel+":source_tmp:"+short] = model.Item{
			Category: "shell_flag",
			Summary:  fmt.Sprintf("sources script from temp directory in %s", rel),
			SHA256:   lineHash,
			Flags:    []string{"source_tmp"},
		}
	}
}

func joinContinuations(content string) []string {
	var out []string
	var buf string

	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)

		if buf == "" && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if strings.HasSuffix(trimmed, `\`) {
			buf += strings.TrimSpace(strings.TrimSuffix(trimmed, `\`)) + " "
			continue
		}
		full := strings.TrimSpace(buf + trimmed)
		buf = ""
		if full != "" {
			out = append(out, full)
		}
	}
	if buf = strings.TrimSpace(buf); buf != "" {
		out = append(out, buf)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
