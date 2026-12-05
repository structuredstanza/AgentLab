package noaadapter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/structuredstanza/norma/noa"
)

// Archives hold verbatim conversation content; both the tier directory and the
// file must be private.
func TestFileArchiverWritesPrivateModes(t *testing.T) {
	root := t.TempDir()
	a := NewFileArchiver(root)
	abs, _, err := a.Write(noa.Tier(1), "block", "start", "end", []byte("verbatim"))
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(abs); err != nil {
		t.Fatal(err)
	} else if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("archive file mode = %o, want 600", perm)
	}
	if st, err := os.Stat(filepath.Dir(abs)); err != nil {
		t.Fatal(err)
	} else if perm := st.Mode().Perm(); perm != 0o700 {
		t.Fatalf("archive dir mode = %o, want 700", perm)
	}
}
