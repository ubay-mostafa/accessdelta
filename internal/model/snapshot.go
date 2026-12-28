package model

import "time"

// SchemaVersion tracks the JSON format so future versions can spot older snapshots.
const SchemaVersion = 1

// FileEntry stores redacted metadata for one watched file or symlink.
// Raw file contents are intentionally omitted so secrets cannot be stored.
type FileEntry struct {
	Mode          string    `json:"mode"`
	IsSymlink     bool      `json:"is_symlink"`
	SymlinkTarget string    `json:"symlink_target,omitempty"`
	Size          int64     `json:"size"`
	ModTime       time.Time `json:"mod_time"`
	SHA256        string    `json:"sha256,omitempty"`
}

// Snapshot is one point-in-time capture of access-related state.
type Snapshot struct {
	SchemaVersion int                  `json:"schema_version"`
	ID            string               `json:"id"`
	Name          string               `json:"name,omitempty"`
	CreatedAt     time.Time            `json:"created_at"`
	ToolVersion   string               `json:"tool_version"`
	Files         map[string]FileEntry `json:"files"`
	Items         map[string]Item      `json:"items,omitempty"`
}

// Item stores one redacted, structured finding (SSH key, directive, shell flag, cron, unit, MCP, hook).
type Item struct {
	Category string   `json:"category"`
	Summary  string   `json:"summary"`
	SHA256   string   `json:"sha256,omitempty"`
	Flags    []string `json:"flags,omitempty"`
}
