package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ubay-mostafa/accessdelta/internal/collector"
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
		fmt.Println("diff: not implemented yet")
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

	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("find home dir: %w", err)
	}

	now := time.Now().UTC()
	id, err := newSnapshotID(now)
	if err != nil {
		return fmt.Errorf("generate snapshot id: %w", err)
	}

	snap := model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            id,
		Name:          *name,
		CreatedAt:     now,
		ToolVersion:   version,
		Files:         map[string]model.FileEntry{},
	}

	collectors := []collector.Collector{
		collector.FileCollector{},
	}
	for _, c := range collectors {
		if err := c.Collect(home, &snap); err != nil {
			return fmt.Errorf("collector %s: %w", c.Name(), err)
		}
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
