package intercept

import (
	"os"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// DecideMany applies one decision to every id and reports each outcome, so the
// batch endpoint never loses a pending row silently.
func TestDecideMany(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("no M1NERVAC0NSOLE_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	input := []byte(`{"command":"id"}`)
	a, err := d.CreateInterceptPending(0, 0, "", "", "Bash", input, "batch test")
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateInterceptPending(0, 0, "", "", "Bash", input, "batch test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id IN ($1,$2)`, a, b)
	})

	ic := New(d)
	res := ic.DecideMany([]int64{a, b}, true)
	if len(res) != 2 || !res[0].OK || !res[1].OK {
		t.Fatalf("DecideMany = %+v, want both ids decided", res)
	}
	for _, id := range []int64{a, b} {
		p, err := d.GetInterceptPending(id)
		if err != nil || p == nil {
			t.Fatalf("pending %d: %v", id, err)
		}
		if p.Status != "allowed" {
			t.Fatalf("pending %d status = %q, want allowed", id, p.Status)
		}
	}

	// A second decision on the same ids fails per id instead of stopping the batch.
	again := ic.DecideMany([]int64{a, 0, b}, false)
	if len(again) != 3 || again[0].OK || again[1].OK || again[2].OK {
		t.Fatalf("second DecideMany = %+v, want every id to fail", again)
	}
	if again[0].Error == "" {
		t.Fatalf("a failed id carries no error: %+v", again[0])
	}
}
