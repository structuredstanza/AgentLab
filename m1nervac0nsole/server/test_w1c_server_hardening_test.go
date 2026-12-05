package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/traffic"
)

func TestVerifyJWTRejectsOtherHMACAndAudience(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	good, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWT(good, key) {
		t.Fatal("a freshly signed token was rejected")
	}
	claims := jwt.RegisteredClaims{
		Subject:   adminUsername,
		Issuer:    jwtIssuer,
		Audience:  jwt.ClaimStrings{jwtAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}
	for name, method := range map[string]jwt.SigningMethod{"HS384": jwt.SigningMethodHS384, "HS512": jwt.SigningMethodHS512} {
		tok, err := jwt.NewWithClaims(method, claims).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if verifyJWT(tok, key) {
			t.Fatalf("%s token was accepted by an HS256 verifier", name)
		}
	}
	wrongAud := claims
	wrongAud.Audience = jwt.ClaimStrings{"some-other-service"}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, wrongAud).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(tok, key) {
		t.Fatal("a token minted for another audience was accepted")
	}
}

// TestSecurityHeadersOnAPIAndUI checks the headers land on both surfaces.
func TestSecurityHeadersOnAPIAndUI(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}, jwtKey: []byte("header-test-key")}
	h := s.Handler()
	for _, path := range []string{"/api/health", "/"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s: X-Content-Type-Options = %q", path, got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
			t.Fatalf("%s: X-Frame-Options = %q", path, got)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != "frame-ancestors 'self'" {
			t.Fatalf("%s: CSP = %q", path, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
			t.Fatalf("%s: Referrer-Policy = %q", path, got)
		}
		if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
			t.Fatalf("%s: HSTS sent over plain HTTP: %q", path, got)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got == "" {
		t.Fatal("HSTS missing on an HTTPS request")
	}
}

func TestHealthHidesVersionWithoutAuth(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}, jwtKey: []byte("health-test-key")}
	BuildVersion = "test-build"
	h := s.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, has := body["version"]; has {
		t.Fatalf("unauthenticated health leaked the build version: %v", body)
	}
	if body["ok"] != true {
		t.Fatalf("health is not ok: %v", body)
	}

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body = map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["version"] != BuildVersion {
		t.Fatalf("authenticated health version = %v, want %q", body["version"], BuildVersion)
	}
}

func TestReadyIsAuthExemptAndReports503(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}, jwtKey: []byte("ready-test-key")}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready without PostgreSQL = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["ready"] != false {
		t.Fatalf("ready body = %v", body)
	}
}

func TestParseTargetTrimsSentencePunctuation(t *testing.T) {
	for _, tc := range []struct {
		text string
		host string
		port int
	}{
		{"Assess http://juiceshop:3000.", "juiceshop", 3000},
		{"See https://example.com/path), then stop", "example.com", 443},
		{"IPv6 http://[::1]:8080", "::1", 8080},
	} {
		_, host, port, ok := parseTarget(tc.text)
		if !ok || host != tc.host || port != tc.port {
			t.Fatalf("parseTarget(%q) = %q:%d ok=%v, want %q:%d", tc.text, host, port, ok, tc.host, tc.port)
		}
	}
}

func TestTrafficListMasksProxyPassword(t *testing.T) {
	tr, err := traffic.OpenWithTransport(filepath.Join(t.TempDir(), "traffic"), ":0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	m := &Manager{dir: t.TempDir(), traffic: tr}
	m.globalProxy = "http://alice:hunter2@proxy.internal:8080"
	s := &Server{m: m, jwtKey: []byte("traffic-test-key")}

	rec := httptest.NewRecorder()
	s.getTraffic(rec, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
	if strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatalf("traffic response leaked the proxy password: %s", rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	proxy, _ := body["proxy"].(string)
	if !strings.Contains(proxy, "alice") {
		t.Fatalf("masked proxy lost its identity: %q", proxy)
	}
}

func TestTrafficExchangeReturnsIDAndTimestamp(t *testing.T) {
	tr, err := traffic.OpenWithTransport(filepath.Join(t.TempDir(), "traffic"), ":0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	if err := tr.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: "https://example.test/a", Status: 200}); err != nil {
		t.Fatal(err)
	}
	rows, _, err := tr.Page(traffic.PageQuery{}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("page: rows=%d err=%v", len(rows), err)
	}
	s := &Server{m: &Manager{dir: t.TempDir(), traffic: tr}, jwtKey: []byte("traffic-test-key")}
	rec := httptest.NewRecorder()
	s.getTrafficExchange(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/exchange?id="+rows[0].ID, nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["id"] != rows[0].ID {
		t.Fatalf("exchange id = %v, want %q", body["id"], rows[0].ID)
	}
	if ts, _ := body["ts"].(float64); ts <= 0 {
		t.Fatalf("exchange timestamp missing: %v", body)
	}
	for _, key := range []string{"req", "resp"} {
		if _, has := body[key]; !has {
			t.Fatalf("exchange is missing %q: %v", key, body)
		}
	}
}

// GET /api/settings must not echo the stored proxy password, and a form that
// PUTs the masked value back must leave the stored credential untouched.
func TestSettingsMaskGlobalProxyAndPreserveOnPut(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	stored := "http://alice:hunter2@proxy.internal:8080"
	if err := m.SetGlobalProxy(stored); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetGlobalProxy("") })
	s := &Server{m: m, jwtKey: []byte("settings-test-key")}
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := do(http.MethodGet, "")
	if strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatalf("GET /api/settings leaked the proxy password: %s", rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	masked, _ := body["global_proxy"].(string)
	if !strings.Contains(masked, "alice") || !strings.Contains(masked, "REDACTED") {
		t.Fatalf("settings global_proxy = %q", masked)
	}

	rec = do(http.MethodPut, fmt.Sprintf(`{"global_proxy":%q}`, masked))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT masked proxy = %d: %s", rec.Code, rec.Body.String())
	}
	if got := m.GlobalProxy(); got != stored {
		t.Fatalf("masked PUT overwrote the stored proxy: %q", got)
	}
}

func TestUpdateFindingReportRefusesAnotherTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	owner, err := m.CreateTask("finding owner", "http://owner.test/", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.CreateTask("other task", "http://other.test/", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ownerID, _ := strconv.ParseInt(owner.ID, 10, 64)
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, ownerID, otherID)
		m.pg.DeleteTask(ownerID)
		m.pg.DeleteTask(otherID)
	})
	finding, err := owner.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: ownerID, ExplorationID: owner.ExpID, Worker: "test",
		VulnClass: "TEST", Name: "scoped report", Severity: "low", Summary: "owner finding",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	tool := s.toolUpdateFindingReport()
	input := json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"report":"rewritten"}`, finding.NodeID))

	res, err := tool.Call(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: otherID}), input, nil)
	if err != nil || !strings.Contains(res.Flatten(), "cannot update this finding") {
		t.Fatalf("another task rewrote the finding: result=%v err=%v", res, err)
	}
	res, err = tool.Call(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: ownerID}), input, nil)
	if err != nil || !strings.Contains(res.Flatten(), "report updated") {
		t.Fatalf("the owning task could not update its finding: result=%v err=%v", res, err)
	}
}
