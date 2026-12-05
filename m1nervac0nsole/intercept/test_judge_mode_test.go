package intercept

import (
	"os"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

var judgeSettingKeys = []string{
	settingJudgeMode, settingJudgeEnabled, settingJudgeProfileID, settingJudgePrompt,
	settingJudgeTimeoutSecs, settingJudgeFailAction, settingJudgeAskTimeoutSecs, settingJudgeAskTimeoutAction,
}

// The judge mode defaults to closed on an install that never configured the
// judge, keeps freeform for installs that already did, and round-trips through
// the config API without an absent mode flipping the stored one.
func TestJudgeModeDefaultsAndRoundTrip(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("no M1NERVAC0NSOLE_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	prev := map[string]*string{}
	for _, k := range judgeSettingKeys {
		v, ok, err := d.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			vv := v
			prev[k] = &vv
		}
	}
	clear := func(t *testing.T) {
		t.Helper()
		for _, k := range judgeSettingKeys {
			if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, k); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() {
		for _, k := range judgeSettingKeys {
			if p := prev[k]; p != nil {
				_ = d.SetSetting(k, *p)
			} else {
				_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}
	})

	ic := New(d)
	clear(t)
	if got := ic.GetJudgeConfig().Mode; got != JudgeModeClosed {
		t.Fatalf("a fresh install defaults to %q, want %q", got, JudgeModeClosed)
	}

	// An install configured before modes existed keeps its freeform behaviour.
	if err := d.SetSetting(settingJudgePrompt, ""); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig().Mode; got != JudgeModeFreeform {
		t.Fatalf("a legacy judge config resolves to %q, want %q", got, JudgeModeFreeform)
	}

	// An explicit stored mode wins over both defaults.
	if err := d.SetSetting(settingJudgeMode, JudgeModeClosed); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig().Mode; got != JudgeModeClosed {
		t.Fatalf("stored closed resolves to %q", got)
	}

	base := JudgeConfig{Enabled: true, ProfileID: 3, TimeoutSeconds: 15, FailAction: "ask",
		AskTimeoutSeconds: 300, AskTimeoutAction: "deny"}
	for _, mode := range []string{JudgeModeClosed, JudgeModeFreeform} {
		cfg := base
		cfg.Mode = mode
		if err := ic.SetJudgeConfig(cfg); err != nil {
			t.Fatal(err)
		}
		got := ic.GetJudgeConfig()
		if got.Mode != mode || !got.Enabled || got.ProfileID != 3 || got.FailAction != "ask" || got.AskTimeoutSeconds != 300 {
			t.Fatalf("round-trip %q: %+v", mode, got)
		}
	}

	// An old client sends no mode; that must preserve the stored one, not reset it.
	cfg := base
	cfg.Mode = ""
	if err := ic.SetJudgeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig().Mode; got != JudgeModeFreeform {
		t.Fatalf("absent mode flipped the stored mode to %q", got)
	}

	// On a fresh install the same empty mode settles on the new default.
	clear(t)
	if err := ic.SetJudgeConfig(base); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig().Mode; got != JudgeModeClosed {
		t.Fatalf("fresh install saved without a mode resolves to %q, want closed", got)
	}

	// On a legacy install it settles on freeform.
	clear(t)
	if err := d.SetSetting(settingJudgeFailAction, "deny"); err != nil {
		t.Fatal(err)
	}
	if err := ic.SetJudgeConfig(base); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig().Mode; got != JudgeModeFreeform {
		t.Fatalf("legacy install saved without a mode resolves to %q, want freeform", got)
	}
}
