package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/gateway"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/limits"
)

// TestNoiseProfileHTTP pins the live profile surface: default off, a PUT that
// persists and applies, and a bad value that changes nothing.
func TestNoiseProfileHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	reset := func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingNoiseProfile) }
	reset()
	t.Cleanup(reset)

	m := &Manager{pg: d, gw: gateway.New(gateway.Config{})}
	s := &Server{m: m}

	decode := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		return out
	}

	rec := httptest.NewRecorder()
	s.getNoise(rec, httptest.NewRequest(http.MethodGet, "/api/noise", nil))
	if rec.Code != http.StatusOK || decode(rec)["profile"] != "off" {
		t.Fatalf("default GET = %d %s, want 200 with profile off", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.putNoise(rec, httptest.NewRequest(http.MethodPut, "/api/noise", strings.NewReader(`{"profile":"polite"}`)))
	if rec.Code != http.StatusOK || decode(rec)["profile"] != "polite" {
		t.Fatalf("PUT polite = %d %s", rec.Code, rec.Body.String())
	}
	if got, ok, _ := d.GetSetting(settingNoiseProfile); !ok || got != "polite" {
		t.Fatalf("stored setting = %q,%v, want polite", got, ok)
	}
	if prof, _ := m.gw.NoiseSnapshot(); prof.Name != "polite" || !prof.Enabled() {
		t.Fatalf("gateway profile = %+v, want the polite profile applied", prof)
	}

	rec = httptest.NewRecorder()
	s.putNoise(rec, httptest.NewRequest(http.MethodPut, "/api/noise", strings.NewReader(`{"profile":"aggressive"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT an unknown profile = %d, want 400", rec.Code)
	}
	if got, _, _ := d.GetSetting(settingNoiseProfile); got != "polite" {
		t.Fatalf("a rejected PUT changed the setting to %q", got)
	}

	// Startup wiring reads the stored value rather than assuming off.
	m.gw.SetNoiseProfile(limits.NoiseProfile{})
	m.ApplyNoiseProfile()
	if prof, _ := m.gw.NoiseSnapshot(); prof.Name != "polite" {
		t.Fatalf("ApplyNoiseProfile = %q, want polite", prof.Name)
	}
}
