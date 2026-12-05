package server

import (
	"os"
	"path/filepath"
	"testing"
)

// A path replaced by a symlink after the walk's Lstat must not be read under the
// original name. os.Root alone permits an in-tree symlink, so the dev/ino
// recheck is what catches this swap.
func TestOpenVerifiedArchiveFileRefusesSwappedSymlink(t *testing.T) {
	payload := t.TempDir()
	victim := filepath.Join(payload, "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(payload, "other.txt")
	if err := os.WriteFile(other, []byte("swapped"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(payload)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := root.Lstat("victim.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(victim); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(other), victim); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, _, err := openVerifiedArchiveFile(root, "victim.txt", info); err == nil {
		t.Fatal("a swapped symlink was opened as the original file")
	}
}

// A journal is a file on disk: identity and path containment are checked before
// any rename, so a planted journal cannot move files out of the data directory.
func TestTaskArchiveStageRefusesPlantedJournal(t *testing.T) {
	dataDir := t.TempDir()
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outside, []byte("do not move"), 0o600); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(dataDir, "archives", "tasks", ".staging", "9")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := archiveStageJournal{
		ArchiveID: 9,
		TaskID:    "42",
		Moves:     []archiveFileMove{{Source: outside, Relative: filepath.Join("..", "..", "escape")}},
	}
	if err := writeArchiveJournal(filepath.Join(staging, "journal.json"), journal); err != nil {
		t.Fatal(err)
	}
	if _, err := stageTaskArchiveFiles(dataDir, 9, "42", 1); err == nil {
		t.Fatal("a journal with an escaping relative path was applied")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("the escaping move ran: %v", err)
	}

	journal.ArchiveID = 8
	journal.Moves = nil
	if err := writeArchiveJournal(filepath.Join(staging, "journal.json"), journal); err != nil {
		t.Fatal(err)
	}
	if _, err := stageTaskArchiveFiles(dataDir, 9, "42", 1); err == nil {
		t.Fatal("a journal for another archive id was accepted")
	}
}
