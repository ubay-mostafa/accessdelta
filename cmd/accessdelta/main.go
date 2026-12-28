package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ubay-mostafa/accessdelta/internal/collector"
	"github.com/ubay-mostafa/accessdelta/internal/diff"
	"github.com/ubay-mostafa/accessdelta/internal/model"
	"github.com/ubay-mostafa/accessdelta/internal/store"
)

const version = "0.0.1"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: accessdelta <snap|list|show|diff|version>")
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "version":
		fmt.Println("accessdelta", version)
	case "snap":
		err = runSnap(os.Args[2:])
	case "list":
		err = runList(os.Args[2:])
	case "show":
		err = runShow(os.Args[2:])
	case "diff":
		err = runDiff(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %q\n", os.Args[1])
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runSnap(args []string) error {
	fs := flag.NewFlagSet("snap", flag.ExitOnError)
	stateDir := fs.String("state", "", "directory to store snapshots")
	name := fs.String("name", "", "optional label for this snapshot")
	_ = fs.Parse(args)

	if fs.NArg() != 0 {
		return fmt.Errorf("usage: accessdelta snap [--name label] [--state dir]")
	}

	dir, err := resolveStateDir(*stateDir)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	id, err := newSnapshotID(now)
	if err != nil {
		return fmt.Errorf("generate snapshot id: %w", err)
	}

	snap, err := collectCurrent(id, *name, now)
	if err != nil {
		return err
	}

	if err := store.Save(dir, snap); err != nil {
		return err
	}
	fmt.Println(id)
	return nil
}

func runList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	stateDir := fs.String("state", "", "directory to store snapshots")
	_ = fs.Parse(args)

	if fs.NArg() != 0 {
		return fmt.Errorf("usage: accessdelta list [--state dir]")
	}

	dir, err := resolveStateDir(*stateDir)
	if err != nil {
		return err
	}

	snaps, err := store.List(dir)
	if err != nil {
		return err
	}
	if len(snaps) == 0 {
		fmt.Println("no snapshots found")
		return nil
	}

	for _, s := range snaps {
		if s.Name != "" {
			fmt.Printf("%s  %s  %d files  %q\n", s.ID, s.CreatedAt.Format(time.RFC3339), len(s.Files), s.Name)
		} else {
			fmt.Printf("%s  %s  %d files\n", s.ID, s.CreatedAt.Format(time.RFC3339), len(s.Files))
		}
	}
	return nil
}

func runShow(args []string) error {
	fs := flag.NewFlagSet("show", flag.ExitOnError)
	stateDir := fs.String("state", "", "directory to store snapshots")
	_ = fs.Parse(args)

	if fs.NArg() != 1 {
		return fmt.Errorf("usage: accessdelta show [--state dir] <id>")
	}

	dir, err := resolveStateDir(*stateDir)
	if err != nil {
		return err
	}

	snap, err := store.Load(dir, fs.Arg(0))
	if err != nil {
		return err
	}

	out, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("format snapshot: %w", err)
	}
	fmt.Println(string(out))
	return nil
}

func runDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	stateDir := fs.String("state", "", "directory to store snapshots")
	against := fs.String("against", "", "snapshot id to compare against (default: latest)")
	asJSON := fs.Bool("json", false, "output changes as JSON")
	_ = fs.Parse(args)

	if fs.NArg() != 0 {
		return fmt.Errorf("usage: accessdelta diff [--against id] [--json] [--state dir]")
	}

	dir, err := resolveStateDir(*stateDir)
	if err != nil {
		return err
	}

	before, err := loadBaseline(dir, *against)
	if err != nil {
		return err
	}

	after, err := collectCurrent("current", "", time.Now().UTC())
	if err != nil {
		return err
	}

	fileChanges := diff.Compare(before, after)
	itemChanges := diff.CompareItems(before, after)

	if *asJSON {
		payload := struct {
			Files []diff.Change     `json:"files"`
			Items []diff.ItemChange `json:"items"`
		}{
			Files: fileChanges,
			Items: itemChanges,
		}
		out, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return fmt.Errorf("format diff: %w", err)
		}
		fmt.Println(string(out))
		return nil
	}

	total := len(fileChanges) + len(itemChanges)
	if total == 0 {
		fmt.Printf("no changes detected since %s\n", before.ID)
		return nil
	}

	fmt.Printf("%d change(s) since %s:\n", total, before.ID)
	for _, c := range fileChanges {
		printChange(c)
	}
	for _, c := range itemChanges {
		printItemChange(c)
	}
	return nil
}

func printItemChange(c diff.ItemChange) {
	switch c.Kind {
	case diff.KindAdded:
		fmt.Printf("+ ADDED     [%s] %q", c.After.Category, c.After.Summary)
		if len(c.After.Flags) > 0 {
			fmt.Printf(" flags=%v", c.After.Flags)
		}
		fmt.Println()
	case diff.KindRemoved:
		fmt.Printf("- REMOVED   [%s] %q\n", c.Before.Category, c.Before.Summary)
	case diff.KindModified:
		fmt.Printf("~ MODIFIED  [%s] %q -> %q\n", c.After.Category, c.Before.Summary, c.After.Summary)
	}
}

func loadBaseline(dir, against string) (model.Snapshot, error) {
	if against != "" {
		return store.Load(dir, against)
	}
	snaps, err := store.List(dir)
	if err != nil {
		return model.Snapshot{}, err
	}
	if len(snaps) == 0 {
		return model.Snapshot{}, fmt.Errorf("no snapshots found; run 'accessdelta snap' first")
	}
	return snaps[0], nil
}

func collectCurrent(id, name string, now time.Time) (model.Snapshot, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("find home dir: %w", err)
	}

	snap := model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            id,
		Name:          name,
		CreatedAt:     now,
		ToolVersion:   version,
		Files:         map[string]model.FileEntry{},
		Items:         map[string]model.Item{},
	}

	collectors := []collector.Collector{
		collector.FileCollector{},
		collector.SSHCollector{},
		collector.ShellCollector{},
		collector.PersistCollector{},
		collector.AgentCollector{},
	}
	for _, c := range collectors {
		if err := c.Collect(home, &snap); err != nil {
			return model.Snapshot{}, fmt.Errorf("collector %s: %w", c.Name(), err)
		}
	}
	return snap, nil
}

func printChange(c diff.Change) {
	switch c.Kind {
	case diff.KindAdded:
		if c.After.IsSymlink {
			fmt.Printf("+ ADDED     %q (mode %s, symlink -> %q)\n", c.Path, c.After.Mode, c.After.SymlinkTarget)
		} else {
			fmt.Printf("+ ADDED     %q (mode %s)\n", c.Path, c.After.Mode)
		}
	case diff.KindRemoved:
		fmt.Printf("- REMOVED   %q (was mode %s)\n", c.Path, c.Before.Mode)
	case diff.KindModified:
		details := []string{}
		if c.ContentChanged {
			details = append(details, "content changed")
		}
		if c.PermissionLoosened {
			details = append(details, fmt.Sprintf("permission LOOSENED %s -> %s", c.Before.Mode, c.After.Mode))
		} else if c.ModeChanged {
			details = append(details, fmt.Sprintf("mode %s -> %s", c.Before.Mode, c.After.Mode))
		}
		if c.SymlinkChanged {
			switch {
			case !c.Before.IsSymlink && c.After.IsSymlink:
				details = append(details, fmt.Sprintf("replaced with symlink -> %q", c.After.SymlinkTarget))
			case c.Before.IsSymlink && !c.After.IsSymlink:
				details = append(details, "symlink replaced with regular file/dir")
			default:
				details = append(details, fmt.Sprintf("symlink target %q -> %q", c.Before.SymlinkTarget, c.After.SymlinkTarget))
			}
		}
		fmt.Printf("~ MODIFIED  %q (%s)\n", c.Path, strings.Join(details, ", "))
	}
}

func resolveStateDir(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	return store.DefaultDir()
}

func newSnapshotID(t time.Time) (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%s", t.Format("20060102T150405Z"), hex.EncodeToString(b[:])), nil
}
