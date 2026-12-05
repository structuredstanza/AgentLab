package intercept

import (
	"os"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// A judge that errors or replies with something unparsable must not allow the
// call by default: the default failure action is a human decision.
func TestJudgeFailActionDefaultsToAsk(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("no M1NERVAC0NSOLE_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	prev, had, err := d.GetSetting(settingJudgeFailAction)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(settingJudgeFailAction, prev)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingJudgeFailAction)
		}
	})
	if had {
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, settingJudgeFailAction); err != nil {
			t.Fatal(err)
		}
	}
	if got := New(d).GetJudgeConfig().FailAction; got != "ask" {
		t.Fatalf("default judge fail action = %q, want ask", got)
	}
}
