package intercept

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// The shipped rm rule must deny the separated-flag spellings and the shell
// spellings of rm: `rm -r -f /etc`, `rm -R -f x`, r\m -rf / and "r"m -rf /.
func TestBuiltinRecursiveForceDeleteDenies(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("no M1NERVAC0NSOLE_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`,
		"[Built-in] Recursive forced delete rm -rf").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Skip("the built-in rm rule is not seeded in this database")
	}
	ic := New(d)
	for _, cmd := range []string{
		"rm -r -f /etc",
		"rm -R -f x",
		`r\m -rf /`,
		`"r"m -rf /`,
	} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		dec, ok := ic.Match("Bash", in)
		if !ok || dec.Action != "deny" {
			t.Errorf("built-in rules did not deny %q: ok=%v dec=%+v", cmd, ok, dec)
		}
	}
}
