package manifest

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"sync"
)

// builtinFS holds the manifests shipped with the binary.
//
// Embedding rather than reading a directory is deliberate: a manifest that is
// missing at run time looks like a tool that is simply unavailable, and a
// deployment that forgets to copy a directory would fail silently. Embedded,
// the tool set is a property of the binary.
//
//go:embed builtin/*.toml
var builtinFS embed.FS

type builtinBundle struct {
	set     *Set
	sources map[string]string
	err     error
}

var loadedBuiltin = sync.OnceValue(func() builtinBundle {
	set, sources, err := loadFS(builtinFS, "builtin")
	return builtinBundle{set: set, sources: sources, err: err}
})

// Builtin returns the manifests compiled into this binary.
func Builtin() (*Set, error) {
	b := loadedBuiltin()
	return b.set, b.err
}

// LoadBuiltin is Builtin with a panic-free error for callers that cannot
// propagate: the embedded set is validated by TestShippedManifestsLoad, so a
// failure here means the binary was built from a broken tree.
func LoadBuiltin() *Set {
	set, err := Builtin()
	if err != nil {
		return &Set{byID: map[string]*Manifest{}}
	}
	return set
}

// BuiltinSource returns the embedded TOML text of a built-in manifest, so an
// editor can start from it and "reset to built-in" has something to restore.
func BuiltinSource(id string) (string, bool) {
	b := loadedBuiltin()
	if b.sources == nil {
		return "", false
	}
	text, ok := b.sources[id]
	return text, ok
}

// loadFS parses every *.toml in dir within fsys.
func loadFS(fsys fs.FS, dir string) (*Set, map[string]string, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read manifest dir: %w", err)
	}
	set := &Set{byID: map[string]*Manifest{}}
	sources := make(map[string]string, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		raw := string(data)
		m, err := Parse(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if _, dup := set.byID[m.ID]; dup {
			return nil, nil, fmt.Errorf("%s: duplicate manifest id %q", e.Name(), m.ID)
		}
		set.byID[m.ID] = m
		set.ids = append(set.ids, m.ID)
		sources[m.ID] = raw
	}
	sort.Strings(set.ids)
	return set, sources, nil
}
