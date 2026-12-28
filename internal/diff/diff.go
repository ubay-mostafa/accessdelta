package diff

import (
	"slices"
	"strconv"
	"strings"

	"github.com/ubay-mostafa/accessdelta/internal/model"
)

// Kind describes how an item changed between two snapshots.
type Kind string

const (
	KindAdded    Kind = "added"
	KindRemoved  Kind = "removed"
	KindModified Kind = "modified"
)

// Change represents one difference for a single file path.
type Change struct {
	Path               string           `json:"path"`
	Kind               Kind             `json:"kind"`
	Before             *model.FileEntry `json:"before,omitempty"`
	After              *model.FileEntry `json:"after,omitempty"`
	ContentChanged     bool             `json:"content_changed,omitempty"`
	ModeChanged        bool             `json:"mode_changed,omitempty"`
	PermissionLoosened bool             `json:"permission_loosened,omitempty"`
	SymlinkChanged     bool             `json:"symlink_changed,omitempty"`
}

// Compare diffs two snapshots and returns file changes sorted by path.
func Compare(before, after model.Snapshot) []Change {
	changes := []Change{}

	for path, afterEntry := range after.Files {
		beforeEntry, existed := before.Files[path]
		if !existed {
			changes = append(changes, Change{
				Path:  path,
				Kind:  KindAdded,
				After: &afterEntry,
			})
			continue
		}

		if c := compareEntry(path, beforeEntry, afterEntry); c != nil {
			changes = append(changes, *c)
		}
	}

	for path, beforeEntry := range before.Files {
		if _, exists := after.Files[path]; !exists {
			changes = append(changes, Change{
				Path:   path,
				Kind:   KindRemoved,
				Before: &beforeEntry,
			})
		}
	}

	slices.SortFunc(changes, func(a, b Change) int {
		return strings.Compare(a.Path, b.Path)
	})
	return changes
}

// ItemChange represents one difference for a structured snapshot item.
type ItemChange struct {
	Key    string      `json:"key"`
	Kind   Kind        `json:"kind"`
	Before *model.Item `json:"before,omitempty"`
	After  *model.Item `json:"after,omitempty"`
}

// CompareItems diffs structured items across two snapshots and returns changes sorted by key.
func CompareItems(before, after model.Snapshot) []ItemChange {
	changes := []ItemChange{}

	for key, afterItem := range after.Items {
		beforeItem, existed := before.Items[key]
		if !existed {
			changes = append(changes, ItemChange{
				Key:   key,
				Kind:  KindAdded,
				After: &afterItem,
			})
			continue
		}
		if beforeItem.Category != afterItem.Category ||
			beforeItem.Summary != afterItem.Summary ||
			beforeItem.SHA256 != afterItem.SHA256 ||
			!slices.Equal(beforeItem.Flags, afterItem.Flags) {
			changes = append(changes, ItemChange{
				Key:    key,
				Kind:   KindModified,
				Before: &beforeItem,
				After:  &afterItem,
			})
		}
	}

	for key, beforeItem := range before.Items {
		if _, exists := after.Items[key]; !exists {
			changes = append(changes, ItemChange{
				Key:    key,
				Kind:   KindRemoved,
				Before: &beforeItem,
			})
		}
	}

	slices.SortFunc(changes, func(a, b ItemChange) int {
		return strings.Compare(a.Key, b.Key)
	})
	return changes
}

func compareEntry(path string, before, after model.FileEntry) *Change {
	contentChanged := before.SHA256 != after.SHA256
	modeChanged := before.Mode != after.Mode
	symlinkChanged := before.IsSymlink != after.IsSymlink || before.SymlinkTarget != after.SymlinkTarget
	loosened := modeChanged && isPermissionLoosened(before.Mode, after.Mode)

	// Ignore mtime-only touches when content, mode, and symlink state are unchanged.
	if !contentChanged && !modeChanged && !symlinkChanged {
		return nil
	}

	return &Change{
		Path:               path,
		Kind:               KindModified,
		Before:             &before,
		After:              &after,
		ContentChanged:     contentChanged,
		ModeChanged:        modeChanged,
		PermissionLoosened: loosened,
		SymlinkChanged:     symlinkChanged,
	}
}

// isPermissionLoosened returns true if any permission bit (including setuid/setgid/sticky)
// is set in afterMode that was not set in beforeMode.
func isPermissionLoosened(beforeMode, afterMode string) bool {
	b, err := strconv.ParseUint(beforeMode, 8, 32)
	if err != nil {
		return false
	}
	a, err := strconv.ParseUint(afterMode, 8, 32)
	if err != nil {
		return false
	}
	return (a &^ b) != 0
}
