package transcript

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/structuredstanza/norma/llm"
)

func TestNewTranscriptFilesArePrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "transcripts")
	store := NewStore(dir)
	w := store.NewWriter("sess", "")
	w.RecordMessage(llm.UserText("hi"), llm.Usage{})
	if err := w.Err(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(store.MainPath("sess")); err != nil {
		t.Fatal(err)
	} else if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("transcript file mode = %o, want 600", perm)
	}
	if st, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	} else if perm := st.Mode().Perm(); perm != 0o700 {
		t.Fatalf("transcript dir mode = %o, want 700", perm)
	}
	// The sidechain directory is created on first write too.
	w = store.NewWriter("sess", "a1")
	w.RecordMessage(llm.UserText("sub"), llm.Usage{})
	if st, err := os.Stat(filepath.Join(dir, "sess", "subagents")); err != nil {
		t.Fatal(err)
	} else if perm := st.Mode().Perm(); perm != 0o700 {
		t.Fatalf("sidechain dir mode = %o, want 700", perm)
	}
}

// The one startup pass narrows a pre-existing tree without ever widening it.
func TestNewStoreTightensExistingTree(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sess"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "sess", "old.jsonl")
	if err := os.WriteFile(file, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	NewStore(dir)
	if st, err := os.Stat(file); err != nil {
		t.Fatal(err)
	} else if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("existing transcript mode = %o, want 600", perm)
	}
	if st, err := os.Stat(filepath.Join(dir, "sess")); err != nil {
		t.Fatal(err)
	} else if perm := st.Mode().Perm(); perm != 0o700 {
		t.Fatalf("existing transcript dir mode = %o, want 700", perm)
	}
}
