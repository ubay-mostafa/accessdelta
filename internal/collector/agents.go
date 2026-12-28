package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

const maxAgentJSONBytes = 4 << 20 // 4 MiB cap (Claude's ~/.claude.json can grow with project state).

type agentFileKind int

const (
	kindClaudeGlobal agentFileKind = iota
	kindSettings
	kindMCPServers
	kindVSCodeMCP
	kindHooksObject
	kindAntigravityHooks
)

type agentFileSpec struct {
	agent string
	rel   string
	label string
	kind  agentFileKind
}

var defaultUserAgentFiles = []agentFileSpec{
	{agent: "claude", rel: ".claude.json", label: ".claude.json", kind: kindClaudeGlobal},
	{agent: "claude", rel: ".claude/settings.json", label: ".claude/settings.json", kind: kindSettings},
	{agent: "cursor", rel: ".cursor/mcp.json", label: ".cursor/mcp.json", kind: kindMCPServers},
	{agent: "cursor", rel: ".cursor/hooks.json", label: ".cursor/hooks.json", kind: kindHooksObject},
	{agent: "vscode", rel: ".config/Code/User/mcp.json", label: "Code/User/mcp.json", kind: kindVSCodeMCP},
	{agent: "gemini", rel: ".gemini/settings.json", label: ".gemini/settings.json", kind: kindSettings},
	{agent: "antigravity", rel: ".gemini/config/mcp_config.json", label: ".gemini/config/mcp_config.json", kind: kindMCPServers},
	{agent: "antigravity", rel: ".gemini/config/hooks.json", label: ".gemini/config/hooks.json", kind: kindAntigravityHooks},
}

var defaultProjectAgentFiles = []agentFileSpec{
	{agent: "claude", rel: ".mcp.json", label: ".mcp.json", kind: kindMCPServers},
	{agent: "claude", rel: ".claude/settings.json", label: ".claude/settings.json", kind: kindSettings},
	{agent: "claude", rel: ".claude/settings.local.json", label: ".claude/settings.local.json", kind: kindSettings},
	{agent: "cursor", rel: ".cursor/mcp.json", label: ".cursor/mcp.json", kind: kindMCPServers},
	{agent: "cursor", rel: ".cursor/hooks.json", label: ".cursor/hooks.json", kind: kindHooksObject},
	{agent: "vscode", rel: ".vscode/mcp.json", label: ".vscode/mcp.json", kind: kindVSCodeMCP},
	{agent: "gemini", rel: ".gemini/settings.json", label: ".gemini/settings.json", kind: kindSettings},
	{agent: "antigravity", rel: ".agents/mcp_config.json", label: ".agents/mcp_config.json", kind: kindMCPServers},
	{agent: "antigravity", rel: ".agents/hooks.json", label: ".agents/hooks.json", kind: kindAntigravityHooks},
}

// AgentCollector parses AI coding agent MCP configs, hooks, command settings, and env overrides
// without storing secret values, raw args, tokens, URLs, or local project paths.
type AgentCollector struct {
	ProjectDir string
}

var _ Collector = AgentCollector{}

func (AgentCollector) Name() string {
	return "agents"
}

func (c AgentCollector) Collect(home string, snap *model.Snapshot) error {
	if snap.Items == nil {
		snap.Items = map[string]model.Item{}
	}

	for _, spec := range defaultUserAgentFiles {
		if err := collectAgentFile(home, "user", spec, snap.Items); err != nil {
			return err
		}
	}
	if c.ProjectDir != "" {
		for _, spec := range defaultProjectAgentFiles {
			if err := collectAgentFile(c.ProjectDir, "project", spec, snap.Items); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectAgentFile(baseDir, scope string, spec agentFileSpec, items map[string]model.Item) error {
	abs := filepath.Join(baseDir, filepath.FromSlash(spec.rel))
	label := spec.label
	if scope == "project" {
		label = "project:" + label
	}

	data, err := readRegularFile(abs, maxAgentJSONBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if errors.Is(err, errNotRegular) {
			if info, lerr := os.Lstat(abs); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				linkTarget, rerr := os.Readlink(abs)
				if rerr != nil {
					linkTarget = "<unreadable>"
				}
				items["agent_symlink:"+spec.agent+":"+label] = model.Item{
					Category: "agent_config",
					Summary:  fmt.Sprintf("%s %s is a symlink -> %s", spec.agent, label, sanitizeComment(linkTarget)),
					SHA256:   sha256Hex(linkTarget),
					Flags:    []string{"agent_symlink"},
				}
			}
			return nil
		}
		if errors.Is(err, errOversized) {
			items["agent_oversized:"+spec.agent+":"+label] = model.Item{
				Category: "agent_config",
				Summary:  fmt.Sprintf("%s %s exceeds parse limit", spec.agent, label),
				Flags:    []string{"unparsed_oversized"},
			}
			return nil
		}
		return fmt.Errorf("read %q: %w", abs, err)
	}

	root, ok := readJSONObject(data)
	if !ok {
		recordMalformedConfig(spec.agent, label, data, items)
		return nil
	}

	switch spec.kind {
	case kindClaudeGlobal:
		parseClaudeGlobal(spec.agent, label, root, items)
	case kindSettings:
		parseSettingsFile(spec.agent, label, root, items)
	case kindMCPServers:
		if raw, exists := root["mcpServers"]; exists {
			parseMCPMap(spec.agent, label, raw, items)
		}
	case kindVSCodeMCP:
		if raw, exists := root["servers"]; exists {
			parseMCPMap(spec.agent, label, raw, items)
		}
	case kindHooksObject:
		if raw, exists := root["hooks"]; exists {
			parseHooksByEvent(spec.agent, label, raw, items)
		}
	case kindAntigravityHooks:
		parseAntigravityHooks(spec.agent, label, root, items)
	}
	return nil
}

func parseClaudeGlobal(agent, label string, root map[string]json.RawMessage, items map[string]model.Item) {
	if raw, exists := root["mcpServers"]; exists {
		parseMCPMap(agent, label, raw, items)
	}
	projRaw, exists := root["projects"]
	if !exists {
		return
	}
	projects, ok := readJSONObject(projRaw)
	if !ok {
		return
	}
	for _, projPath := range sortedKeys(projects) {
		projObj, ok := readJSONObject(projects[projPath])
		if !ok {
			continue
		}
		if mcpRaw, hasMCP := projObj["mcpServers"]; hasMCP {
			// Hash the project path so local directory names never leak into snapshots.
			parseMCPMap(agent, label+":proj-"+sha256Hex(projPath)[:8], mcpRaw, items)
		}
	}
}

func parseSettingsFile(agent, label string, root map[string]json.RawMessage, items map[string]model.Item) {
	if raw, exists := root["mcpServers"]; exists {
		parseMCPMap(agent, label, raw, items)
	}
	if raw, exists := root["hooks"]; exists {
		parseHooksByEvent(agent, label, raw, items)
	}
	if raw, exists := root["env"]; exists {
		parseEnvMap(agent, label, raw, items)
	}
	if raw, exists := root["apiKeyHelper"]; exists {
		if cmd := jsonString(raw); cmd != "" {
			recordExecSetting(agent, label, "apiKeyHelper", cmd, raw, items)
		}
	}
	if raw, exists := root["statusLine"]; exists {
		if obj, ok := readJSONObject(raw); ok {
			if cmd := jsonString(obj["command"]); cmd != "" {
				recordExecSetting(agent, label, "statusLine", cmd, raw, items)
			}
		} else if cmd := jsonString(raw); cmd != "" {
			recordExecSetting(agent, label, "statusLine", cmd, raw, items)
		}
	}
}

func recordExecSetting(agent, label, key, cmd string, raw json.RawMessage, items map[string]model.Item) {
	flags := append([]string{"agent_exec_setting"}, cmdFlags(cmd)...)
	items["agent_hook:"+agent+":"+label+":"+key] = model.Item{
		Category: "agent_hook",
		Summary:  fmt.Sprintf("%s %s %s (exec=%s)", agent, label, key, extractExecBasename(cmd)),
		SHA256:   sha256Hex(string(raw)),
		Flags:    sortUnique(flags),
	}
}

func parseEnvMap(agent, label string, raw json.RawMessage, items map[string]model.Item) {
	envObj, ok := readJSONObject(raw)
	if !ok {
		return
	}
	for _, envName := range sortedKeys(envObj) {
		if envName == "" {
			continue
		}
		flags := []string{"agent_env"}
		if sensitiveEnvNames[envName] {
			flags = append(flags, "sensitive_env")
		}
		items["agent_env:"+agent+":"+label+":"+sha256Hex(envName)[:8]] = model.Item{
			Category: "agent_env",
			Summary:  fmt.Sprintf("%s %s env %s", agent, label, sanitizeComment(envName)),
			SHA256:   sha256Hex(envName + "|" + string(envObj[envName])),
			Flags:    sortUnique(flags),
		}
	}
}

func parseMCPMap(agent, label string, raw json.RawMessage, items map[string]model.Item) {
	servers, ok := readJSONObject(raw)
	if !ok {
		return
	}
	for _, name := range sortedKeys(servers) {
		serverRaw := servers[name]
		safeName := sanitizeComment(name)
		key := "agent_mcp:" + agent + ":" + label + ":" + sha256Hex(name)[:8]

		obj, ok := readJSONObject(serverRaw)
		if !ok {
			items[key] = model.Item{
				Category: "agent_mcp",
				Summary:  fmt.Sprintf("%s %s mcp %s (unparsed entry)", agent, label, safeName),
				SHA256:   sha256Hex(name + "|" + string(serverRaw)),
				Flags:    []string{"agent_mcp", "malformed_config"},
			}
			continue
		}

		flags := []string{"agent_mcp"}
		parts := []string{agent, label, "mcp", safeName}

		cmd := jsonString(obj["command"])
		serverURL := firstNonEmpty(
			jsonString(obj["url"]),
			jsonString(obj["serverUrl"]),
			jsonString(obj["httpUrl"]),
			jsonString(obj["sseUrl"]),
		)

		if cmd != "" {
			parts = append(parts, "exec="+extractExecBasename(cmd))
			flags = append(flags, cmdFlags(cmd)...)
		} else if serverURL != "" {
			parts = append(parts, "transport=remote")
			flags = append(flags, "remote_mcp")
			if isInsecureHTTP(serverURL) {
				flags = append(flags, "insecure_http")
			}
		}

		if envNames := jsonMapStringKeys(obj["env"]); len(envNames) > 0 {
			parts = append(parts, "env="+strings.Join(envNames, ","))
			flags = append(flags, "has_env")
			for _, en := range envNames {
				if sensitiveEnvNames[en] {
					flags = append(flags, "sensitive_env")
				}
			}
		}
		if hdrNames := jsonMapStringKeys(obj["headers"]); len(hdrNames) > 0 {
			parts = append(parts, "headers="+strings.Join(hdrNames, ","))
			flags = append(flags, "has_headers")
		}

		items[key] = model.Item{
			Category: "agent_mcp",
			Summary:  strings.Join(parts, " "),
			SHA256:   sha256Hex(name + "|" + string(serverRaw)),
			Flags:    sortUnique(flags),
		}
	}
}

func parseAntigravityHooks(agent, label string, root map[string]json.RawMessage, items map[string]model.Item) {
	for _, topKey := range sortedKeys(root) {
		topRaw := root[topKey]
		if _, ok := readJSONObject(topRaw); !ok {
			continue
		}
		if topKey == "hooks" {
			parseHooksByEvent(agent, label, topRaw, items)
		} else {
			parseHooksByEvent(agent, label+":"+sanitizeComment(topKey), topRaw, items)
		}
	}
}

func parseHooksByEvent(agent, label string, raw json.RawMessage, items map[string]model.Item) {
	events, ok := readJSONObject(raw)
	if !ok {
		return
	}
	for _, eventName := range sortedKeys(events) {
		var entries []json.RawMessage
		if err := json.Unmarshal(events[eventName], &entries); err != nil {
			continue
		}
		for _, elem := range entries {
			elemObj, ok := readJSONObject(elem)
			if !ok {
				recordHookHandler(agent, label, eventName, "", elem, items)
				continue
			}
			matcher := jsonString(elemObj["matcher"])
			if nestedRaw, hasNested := elemObj["hooks"]; hasNested {
				var handlers []json.RawMessage
				if err := json.Unmarshal(nestedRaw, &handlers); err == nil {
					for _, hRaw := range handlers {
						recordHookHandler(agent, label, eventName, matcher, hRaw, items)
					}
					continue
				}
			}
			recordHookHandler(agent, label, eventName, matcher, elem, items)
		}
	}
}

func recordHookHandler(agent, label, eventName, matcher string, raw json.RawMessage, items map[string]model.Item) {
	h := sha256Hex(eventName + "|" + matcher + "|" + string(raw))
	safeEvent := sanitizeComment(eventName)
	key := "agent_hook:" + agent + ":" + label + ":" + safeEvent + ":" + h[:10]

	obj, ok := readJSONObject(raw)
	if !ok {
		items[key] = model.Item{
			Category: "agent_hook",
			Summary:  fmt.Sprintf("%s %s %s hook (unparsed)", agent, label, safeEvent),
			SHA256:   h,
			Flags:    []string{"agent_hook", "malformed_config"},
		}
		return
	}

	flags := []string{"agent_hook"}
	parts := []string{agent, label, safeEvent, "hook"}

	hookType := jsonString(obj["type"])
	if hookType != "" {
		parts = append(parts, "type="+sanitizeComment(hookType))
	}

	cmd := jsonString(obj["command"])
	hookURL := jsonString(obj["url"])

	if cmd != "" {
		parts = append(parts, "exec="+extractExecBasename(cmd))
		flags = append(flags, cmdFlags(cmd)...)
	}
	if hookURL != "" || strings.EqualFold(hookType, "http") {
		flags = append(flags, "http_hook")
		if hookURL != "" && isInsecureHTTP(hookURL) {
			flags = append(flags, "insecure_http")
		}
	}
	if hdrNames := jsonMapStringKeys(obj["headers"]); len(hdrNames) > 0 {
		parts = append(parts, "headers="+strings.Join(hdrNames, ","))
		flags = append(flags, "has_headers")
	}

	items[key] = model.Item{
		Category: "agent_hook",
		Summary:  strings.Join(parts, " "),
		SHA256:   h,
		Flags:    sortUnique(flags),
	}
}

func recordMalformedConfig(agent, label string, data []byte, items map[string]model.Item) {
	items["agent_malformed:"+agent+":"+label] = model.Item{
		Category: "agent_config",
		Summary:  fmt.Sprintf("%s %s is invalid JSON", agent, label),
		SHA256:   sha256Hex(string(data)),
		Flags:    []string{"malformed_config"},
	}
}

func readJSONObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return nil, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, false
	}
	return m, true
}

func jsonString(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func jsonMapStringKeys(raw json.RawMessage) []string {
	m, ok := readJSONObject(raw)
	if !ok {
		return nil
	}
	keys := sortedKeys(m)
	for i := range keys {
		keys[i] = sanitizeComment(keys[i])
	}
	return keys
}

func isInsecureHTTP(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host != "" && host != "localhost" && host != "127.0.0.1" && host != "::1"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
