package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

const maxSystemdEntries = 500

var (
	reTmpPath       = regexp.MustCompile(`(^|[\s"'=;&|])(/tmp/|/var/tmp/|/dev/shm/)`)
	reCronEnvLine   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	reEnvName       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reSafeSchedTok  = regexp.MustCompile(`^[A-Za-z0-9*/,@-]+$`)
	reSafeExecLabel = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,48}$`)
)

var sensitiveEnvNames = map[string]bool{
	"LD_PRELOAD":            true,
	"LD_LIBRARY_PATH":       true,
	"DYLD_INSERT_LIBRARIES": true,
	"PYTHONPATH":            true,
	"PROMPT_COMMAND":        true,
	"BASH_ENV":              true,
	"ENV":                   true,
	"ZDOTDIR":               true,
	"NODE_OPTIONS":          true,
	"HTTP_PROXY":            true,
	"HTTPS_PROXY":           true,
	"ALL_PROXY":             true,
	"SSH_AUTH_SOCK":         true,
	"PATH":                  true,
}

// PersistCollector checks user crontabs and systemd user units without storing raw commands or secret values.
type PersistCollector struct {
	// RunCrontab overrides executing `crontab -l` (useful for unit tests).
	RunCrontab func() ([]byte, error)
}

var _ Collector = PersistCollector{}

func (PersistCollector) Name() string {
	return "persist"
}

func (c PersistCollector) Collect(home string, snap *model.Snapshot) error {
	if snap.Items == nil {
		snap.Items = map[string]model.Item{}
	}
	if err := c.collectCrontab(snap); err != nil {
		return err
	}
	return collectSystemdUser(filepath.Join(home, ".config", "systemd", "user"), snap)
}

func (c PersistCollector) collectCrontab(snap *model.Snapshot) error {
	var (
		out []byte
		err error
	)
	if c.RunCrontab != nil {
		out, err = c.RunCrontab()
	} else {
		out, err = runCrontabCommand()
	}
	if err != nil {
		if errors.Is(err, errOversized) {
			snap.Items["cron:oversized"] = model.Item{
				Category: "cron",
				Summary:  "user crontab exceeds parse limit",
				Flags:    []string{"unparsed_oversized"},
			}
			return nil
		}
		return err
	}
	if len(out) == 0 {
		return nil
	}
	parseCrontab(out, snap.Items)
	return nil
}

func runCrontabCommand() ([]byte, error) {
	if runtime.GOOS == "windows" {
		return nil, nil
	}
	if _, err := exec.LookPath("crontab"); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("lookup crontab: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "crontab", "-l")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("crontab stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("crontab stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start crontab -l: %w", err)
	}

	errCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(stderr, 4096))
		_, _ = io.Copy(io.Discard, stderr)
		errCh <- string(b)
	}()

	out, readErr := io.ReadAll(io.LimitReader(stdout, maxTextBytes+1))
	if int64(len(out)) > maxTextBytes {
		cancel()
		errText := <-errCh
		_ = cmd.Wait()
		_ = errText
		return nil, errOversized
	}
	_, _ = io.Copy(io.Discard, stdout)
	errText := <-errCh
	waitErr := cmd.Wait()

	if readErr != nil {
		return nil, fmt.Errorf("read crontab output: %w", readErr)
	}
	if waitErr != nil {
		combined := strings.ToLower(errText + "\n" + string(out))
		if strings.Contains(combined, "no crontab for") {
			return nil, nil
		}
		return nil, fmt.Errorf("crontab -l: %w (%s)", waitErr, sanitizeComment(errText))
	}
	return out, nil
}

func parseCrontab(data []byte, items map[string]model.Item) {
	if int64(len(data)) > maxTextBytes {
		items["cron:oversized"] = model.Item{
			Category: "cron",
			Summary:  "user crontab exceeds parse limit",
			Flags:    []string{"unparsed_oversized"},
		}
		return
	}

	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if m := reCronEnvLine.FindStringSubmatch(line); m != nil {
			envName := m[1]
			h := sha256Hex(line)
			flags := []string{"cron_env"}
			if sensitiveEnvNames[envName] {
				flags = append(flags, "sensitive_env")
			}
			items["cron_env:"+envName+":"+h[:8]] = model.Item{
				Category: "cron",
				Summary:  fmt.Sprintf("cron env %s set", envName),
				SHA256:   h,
				Flags:    flags,
			}
			continue
		}

		schedule, cmd, ok := splitCronJob(line)
		if !ok {
			h := sha256Hex(line)
			items["cron:raw:"+h[:12]] = model.Item{
				Category: "cron",
				Summary:  "unrecognized line in user crontab",
				SHA256:   h,
				Flags:    []string{"malformed_cron"},
			}
			continue
		}

		flags := []string{"cron_job"}
		if strings.ToLower(schedule) == "@reboot" {
			flags = append(flags, "reboot")
		}
		flags = append(flags, cmdFlags(cmd)...)
		flags = sortUnique(flags)

		h := sha256Hex(schedule + "|" + cmd)
		items["cron:"+h[:12]] = model.Item{
			Category: "cron",
			Summary:  fmt.Sprintf("cron %s (exec=%s)", safeSchedule(schedule), extractExecBasename(cmd)),
			SHA256:   h,
			Flags:    flags,
		}
	}
}

func collectSystemdUser(unitDir string, snap *model.Snapshot) error {
	info, err := os.Lstat(unitDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat systemd user dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(unitDir)
		if err != nil {
			return fmt.Errorf("readlink systemd user dir: %w", err)
		}
		snap.Items["systemd:user_dir"] = model.Item{
			Category: "systemd_unit",
			Summary:  fmt.Sprintf(".config/systemd/user is a symlink -> %s", sanitizeComment(target)),
			SHA256:   sha256Hex(target),
			Flags:    []string{"external_target", "systemd_symlink"},
		}
		return nil
	}
	if !info.IsDir() {
		return nil
	}

	seen := 0
	return filepath.WalkDir(unitDir, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if fullPath == unitDir {
			return nil
		}

		seen++
		if seen > maxSystemdEntries {
			snap.Items["systemd:truncated"] = model.Item{
				Category: "systemd_unit",
				Summary:  fmt.Sprintf("systemd user scan truncated after %d entries", maxSystemdEntries),
				Flags:    []string{"scan_truncated"},
			}
			return fs.SkipAll
		}

		rel, err := filepath.Rel(unitDir, fullPath)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)

		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(fullPath)
			if err != nil {
				return fmt.Errorf("readlink %q: %w", fullPath, err)
			}
			flags := []string{"systemd_symlink"}
			if strings.Contains(relSlash, ".wants/") {
				flags = append(flags, "wants_enabled")
			}
			if target == "/dev/null" {
				flags = append(flags, "masked")
			} else if !isStandardSystemdTarget(fullPath, target, unitDir) {
				flags = append(flags, "external_target")
			}
			snap.Items["systemd:"+relSlash] = model.Item{
				Category: "systemd_unit",
				Summary:  fmt.Sprintf("systemd symlink %s -> %s", sanitizeComment(relSlash), sanitizeComment(target)),
				SHA256:   sha256Hex(relSlash + "|" + target),
				Flags:    sortUnique(flags),
			}
			return nil
		}

		if d.IsDir() || !isSystemdUnitFile(relSlash) {
			return nil
		}

		data, err := readRegularFile(fullPath, maxTextBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, errNotRegular) {
				return nil
			}
			if errors.Is(err, errOversized) {
				snap.Items["systemd:"+relSlash] = model.Item{
					Category: "systemd_unit",
					Summary:  fmt.Sprintf("systemd %s exceeds parse limit", sanitizeComment(relSlash)),
					Flags:    []string{"unparsed_oversized"},
				}
				return nil
			}
			return fmt.Errorf("read %q: %w", fullPath, err)
		}

		snap.Items["systemd:"+relSlash] = parseSystemdUnit(relSlash, data)
		return nil
	})
}

func parseSystemdUnit(relSlash string, data []byte) model.Item {
	flags := []string{"systemd_unit"}
	if strings.HasSuffix(relSlash, ".conf") && strings.Contains(relSlash, ".d/") {
		flags = append(flags, "dropin_override")
	}

	var execNames, envNames []string
	for _, line := range joinSystemdLines(string(data)) {
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])

		switch key {
		case "execstart", "execstartpre", "execstartpost", "execreload", "execstop":
			if val == "" {
				continue
			}
			clean := strings.TrimLeft(val, "-+@!:")
			execNames = append(execNames, extractExecBasename(clean))
			flags = append(flags, cmdFlags(clean)...)
		case "environment":
			for _, name := range extractEnvNames(val) {
				envNames = append(envNames, name)
				if sensitiveEnvNames[name] {
					flags = append(flags, "sensitive_env")
				}
			}
		case "environmentfile":
			flags = append(flags, "env_file")
		case "oncalendar", "onbootsec", "onstartupsec", "onunitactivesec":
			flags = append(flags, "timer_trigger")
		case "wantedby", "requiredby":
			flags = append(flags, "install_enabled")
		}
	}

	parts := []string{sanitizeComment(relSlash)}
	if execNames = sortUnique(execNames); len(execNames) > 0 {
		parts = append(parts, "exec="+strings.Join(execNames, ","))
	}
	if envNames = sortUnique(envNames); len(envNames) > 0 {
		parts = append(parts, "env="+strings.Join(envNames, ","))
	}

	return model.Item{
		Category: "systemd_unit",
		Summary:  "systemd " + strings.Join(parts, " "),
		SHA256:   sha256Hex(string(data)),
		Flags:    sortUnique(flags),
	}
}

func cmdFlags(cmd string) []string {
	var flags []string
	if reDownloadExec.MatchString(cmd) {
		flags = append(flags, "download_exec")
	}
	if reEncodedExec.MatchString(cmd) {
		flags = append(flags, "encoded_exec")
	}
	if reSourceTmp.MatchString(cmd) {
		flags = append(flags, "source_tmp")
	}
	if reTmpPath.MatchString(cmd) {
		flags = append(flags, "tmp_path")
	}
	return flags
}

func splitCronJob(line string) (schedule, cmd string, ok bool) {
	if strings.HasPrefix(line, "@") {
		idx := strings.IndexAny(line, " \t")
		if idx <= 1 {
			return "", "", false
		}
		cmd = strings.TrimSpace(line[idx:])
		if cmd == "" {
			return "", "", false
		}
		return line[:idx], cmd, true
	}

	i := 0
	fields := 0
	for fields < 5 {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		if i == start {
			return "", "", false
		}
		fields++
	}
	schedule = strings.Join(strings.Fields(line[:i]), " ")
	cmd = strings.TrimSpace(line[i:])
	if cmd == "" {
		return "", "", false
	}
	return schedule, cmd, true
}

func safeSchedule(s string) string {
	for _, tok := range strings.Fields(s) {
		if !reSafeSchedTok.MatchString(tok) {
			return "custom"
		}
	}
	return s
}

func extractExecBasename(cmd string) string {
	for _, tok := range splitShellWords(cmd) {
		if reCronEnvLine.MatchString(tok) {
			continue
		}
		base := path.Base(tok)
		if reSafeExecLabel.MatchString(base) {
			return base
		}
		return "<cmd>"
	}
	return "<cmd>"
}

func extractEnvNames(val string) []string {
	var names []string
	for _, tok := range splitShellWords(val) {
		idx := strings.IndexByte(tok, '=')
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(tok[:idx])
		if reEnvName.MatchString(name) {
			names = append(names, name)
		}
	}
	return names
}

func splitShellWords(s string) []string {
	var (
		words    []string
		buf      strings.Builder
		inSingle bool
		inDouble bool
		escaped  bool
		hasToken bool
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			buf.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if !inSingle && c == '\\' {
			escaped = true
			hasToken = true
			continue
		}
		if !inDouble && c == '\'' {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if !inSingle && c == '"' {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t') {
			if hasToken {
				words = append(words, buf.String())
				buf.Reset()
				hasToken = false
			}
			continue
		}
		buf.WriteByte(c)
		hasToken = true
	}
	if hasToken {
		words = append(words, buf.String())
	}
	return words
}

func joinSystemdLines(content string) []string {
	var out []string
	var buf string
	for _, raw := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if buf == "" && (trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";")) {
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

func isSystemdUnitFile(relSlash string) bool {
	ext := strings.ToLower(path.Ext(relSlash))
	switch ext {
	case ".service", ".timer", ".path", ".socket":
		return true
	case ".conf":
		return strings.Contains(relSlash, ".d/")
	default:
		return false
	}
}

func isStandardSystemdTarget(linkPath, target, unitDir string) bool {
	targetSlash := filepath.ToSlash(target)
	if !strings.HasPrefix(targetSlash, "/") {
		targetSlash = path.Clean(path.Join(filepath.ToSlash(filepath.Dir(linkPath)), targetSlash))
	} else {
		targetSlash = path.Clean(targetSlash)
	}
	unitSlash := path.Clean(filepath.ToSlash(unitDir))
	for _, prefix := range []string{
		unitSlash,
		"/usr/lib/systemd/user",
		"/lib/systemd/user",
		"/etc/systemd/user",
	} {
		if targetSlash == prefix || strings.HasPrefix(targetSlash, prefix+"/") {
			return true
		}
	}
	return false
}

func sortUnique(vals []string) []string {
	if len(vals) == 0 {
		return vals
	}
	slices.Sort(vals)
	return slices.Compact(vals)
}
