package collector

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

const maxTextBytes = 1 << 20 // 1 MiB cap for text config parsing.

var sshKeyTypes = map[string]bool{
	"ssh-rsa":                            true,
	"ssh-dss":                            true,
	"ssh-ed25519":                        true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-ed25519-cert-v01@openssh.com":   true,
	"ssh-rsa-cert-v01@openssh.com":       true,
}

var sshRiskyDirectives = map[string]struct {
	flag     string
	ignoreNo bool
}{
	"proxycommand":       {flag: "exec_directive"},
	"localcommand":       {flag: "exec_directive"},
	"permitlocalcommand": {flag: "exec_directive", ignoreNo: true},
	"proxyjump":          {flag: "forward_directive"},
	"remoteforward":      {flag: "forward_directive"},
	"dynamicforward":     {flag: "forward_directive"},
	"forwardagent":       {flag: "forward_directive", ignoreNo: true},
	"include":            {flag: "include_directive"},
	"match":              {flag: "match_directive"},
}

// SSHCollector parses ~/.ssh/authorized_keys and risky ~/.ssh/config directives without storing raw values.
type SSHCollector struct{}

var _ Collector = SSHCollector{}

func (SSHCollector) Name() string {
	return "ssh"
}

func (SSHCollector) Collect(home string, snap *model.Snapshot) error {
	if snap.Items == nil {
		snap.Items = map[string]model.Item{}
	}

	if err := collectAuthorizedKeys(filepath.Join(home, ".ssh", "authorized_keys"), snap); err != nil {
		return err
	}
	return collectSSHConfig(filepath.Join(home, ".ssh", "config"), snap)
}

func collectAuthorizedKeys(path string, snap *model.Snapshot) error {
	data, err := readRegularFile(path, maxTextBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, errNotRegular) {
			return nil
		}
		if errors.Is(err, errOversized) {
			snap.Items["ssh_key:oversized"] = model.Item{
				Category: "ssh_key",
				Summary:  ".ssh/authorized_keys exceeds parse limit",
				Flags:    []string{"unparsed_oversized"},
			}
			return nil
		}
		return fmt.Errorf("read authorized_keys: %w", err)
	}

	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		options, keyType, blob, comment, ok := splitAuthorizedKeyLine(line)
		if !ok {
			h := sha256Hex(line)
			snap.Items["ssh_key:raw:"+h[:12]] = model.Item{
				Category: "ssh_key",
				Summary:  "unrecognized line in .ssh/authorized_keys",
				SHA256:   h,
				Flags:    []string{"malformed_key"},
			}
			continue
		}

		flags := []string{}
		var fp string
		decoded, err := base64.StdEncoding.DecodeString(blob)
		if err != nil || len(decoded) == 0 {
			fp = "raw:" + sha256Hex(blob)[:12]
			flags = append(flags, "malformed_key")
		} else {
			sum := sha256.Sum256(decoded)
			fp = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		}

		if options != "" {
			flags = append(flags, "has_options")
			if hasSSHOption(options, "command") {
				flags = append(flags, "option:command")
			}
			if hasSSHOption(options, "permitopen") {
				flags = append(flags, "option:permitopen")
			}
			if hasSSHOption(options, "tunnel") {
				flags = append(flags, "option:tunnel")
			}
		}

		summary := fmt.Sprintf("%s %s", keyType, fp)
		if c := sanitizeComment(comment); c != "" {
			summary += " (" + c + ")"
		}

		// Include options in the key ID so a duplicate key with command="..." never overwrites a benign line.
		keyID := "ssh_key:" + fp + ":" + sha256Hex(keyType + "|" + options + "|" + blob)[:8]
		snap.Items[keyID] = model.Item{
			Category: "ssh_key",
			Summary:  summary,
			SHA256:   sha256Hex(keyType + "|" + options + "|" + blob + "|" + comment),
			Flags:    flags,
		}
	}
	return nil
}

func collectSSHConfig(path string, snap *model.Snapshot) error {
	data, err := readRegularFile(path, maxTextBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, errNotRegular) {
			return nil
		}
		if errors.Is(err, errOversized) {
			snap.Items["ssh_config:oversized"] = model.Item{
				Category: "ssh_config",
				Summary:  ".ssh/config exceeds parse limit",
				Flags:    []string{"unparsed_oversized"},
			}
			return nil
		}
		return fmt.Errorf("read ssh config: %w", err)
	}

	currentHost := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		idx := strings.IndexAny(line, " \t=")
		if idx <= 0 {
			continue
		}
		rawName := strings.Trim(line[:idx], `"`)
		directive := strings.ToLower(rawName)
		value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[idx:]), "="))

		if directive == "host" {
			currentHost = strings.ToLower(value)
			continue
		}
		if directive == "match" {
			currentHost = "match:" + strings.ToLower(value)
		}

		rule, risky := sshRiskyDirectives[directive]
		if !risky {
			continue
		}
		if rule.ignoreNo && strings.ToLower(value) == "no" {
			continue
		}

		flags := []string{rule.flag}
		if directive == "match" && strings.Contains(strings.ToLower(value), "exec") {
			flags = append(flags, "exec_directive")
		}

		h := sha256Hex(currentHost + "|" + directive + "|" + value)
		snap.Items["ssh_config:"+directive+":"+h[:12]] = model.Item{
			Category: "ssh_config",
			Summary:  fmt.Sprintf("%s directive in .ssh/config", rawName),
			SHA256:   h,
			Flags:    flags,
		}
	}
	return nil
}

func splitAuthorizedKeyLine(line string) (options, keyType, blob, comment string, ok bool) {
	type token struct {
		text  string
		start int
		end   int
	}
	inQuotes := false
	escaped := false
	start := 0
	var tokens []token

	for i := 0; i <= len(line); i++ {
		var c byte
		if i < len(line) {
			c = line[i]
		}
		if escaped {
			escaped = false
			continue
		}
		if inQuotes && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if i == len(line) || (!inQuotes && (c == ' ' || c == '\t')) {
			if i > start {
				tokens = append(tokens, token{line[start:i], start, i})
			}
			start = i + 1
		}
	}

	for i := 0; i < len(tokens); i++ {
		if sshKeyTypes[tokens[i].text] && i+1 < len(tokens) {
			options = strings.TrimSpace(line[:tokens[i].start])
			keyType = tokens[i].text
			blob = tokens[i+1].text
			comment = strings.TrimSpace(line[tokens[i+1].end:])
			return options, keyType, blob, comment, true
		}
	}
	return "", "", "", "", false
}

func hasSSHOption(opts, name string) bool {
	target := strings.ToLower(name)
	inQuotes := false
	escaped := false
	start := 0
	for i := 0; i <= len(opts); i++ {
		var c byte
		if i < len(opts) {
			c = opts[i]
		}
		if escaped {
			escaped = false
			continue
		}
		if inQuotes && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if i == len(opts) || (!inQuotes && (c == ',' || c == ' ' || c == '\t')) {
			token := strings.ToLower(strings.TrimSpace(opts[start:i]))
			if token == target || strings.HasPrefix(token, target+"=") {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func sanitizeComment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 64 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
