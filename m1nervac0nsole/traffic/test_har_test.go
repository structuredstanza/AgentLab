package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// openTestTraffic opens a store with no origin hook: these tests exercise the
// store API, not forwarding.
func openTestTraffic(t *testing.T) *Traffic {
	t.Helper()
	tr, err := OpenWithTransport(filepath.Join(t.TempDir(), "traffic"), ":0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// seedExchange inserts one stored exchange row directly, with bodies.
func seedExchange(t *testing.T, tr *Traffic, id, rawURL, method, reqHead string, reqBody []byte, respHead string, respBody []byte, contentType string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, id, 1, hostOf(rawURL), method, "/", rawURL, 200, contentType, len(reqBody), len(respBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, reqHead, reqBody, respHead, respBody); err != nil {
		t.Fatal(err)
	}
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func testHARDocument(t *testing.T) []byte {
	t.Helper()
	doc := map[string]any{"log": map[string]any{
		"version": "1.2",
		"creator": map[string]any{"name": "test", "version": "1"},
		"entries": []any{
			map[string]any{
				"startedDateTime": "2026-01-02T03:04:05Z",
				"request": map[string]any{
					"method": "GET", "url": "https://api.example.test/login?next=%2F",
					"httpVersion": "HTTP/1.1",
					"headers":     []any{map[string]any{"name": "Accept", "value": "*/*"}},
					"headersSize": -1, "bodySize": 0,
				},
				"response": map[string]any{
					"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
					"headers":     []any{map[string]any{"name": "Content-Type", "value": "text/plain"}},
					"content":     map[string]any{"size": 2, "mimeType": "text/plain", "text": "ok"},
					"headersSize": -1, "bodySize": 2,
				},
				"timings": map[string]any{"send": -1, "wait": -1, "receive": -1},
			},
			map[string]any{
				"startedDateTime": "2026-01-02T03:04:06Z",
				"request": map[string]any{
					"method": "POST", "url": "https://api.example.test/api",
					"httpVersion": "HTTP/1.1",
					"headers":     []any{map[string]any{"name": "Content-Type", "value": "application/json"}},
					"postData":    map[string]any{"mimeType": "application/json", "text": `{"a":1}`},
				},
				"response": map[string]any{
					"status": 201, "statusText": "Created", "httpVersion": "HTTP/1.1",
					"headers": []any{},
					"content": map[string]any{"size": 4, "mimeType": "application/json", "text": "true", "encoding": ""},
				},
				"timings": map[string]any{"send": -1, "wait": -1, "receive": -1},
			},
		},
	}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestHARImportDeterministicIDsAndRoundTrip: the same document imports the same
// deterministic ids twice, skips on the second pass, and an export of those ids
// re-imports into a fresh store with the exact same ids.
func TestHARImportDeterministicIDsAndRoundTrip(t *testing.T) {
	tr := openTestTraffic(t)
	raw := testHARDocument(t)
	first, err := tr.ImportHAR(raw, HARImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if first.Imported != 2 || first.Failed != 0 {
		t.Fatalf("first import = %+v", first)
	}
	rows, total, err := tr.Page(PageQuery{}, 0, 10)
	if err != nil || total != 2 {
		t.Fatalf("page = %d rows, total %d, err %v", len(rows), total, err)
	}
	ids := []string{rows[0].ID, rows[1].ID}
	for _, id := range ids {
		if !strings.HasPrefix(id, "har-") {
			t.Fatalf("imported id %q is not content-derived", id)
		}
	}
	second, err := tr.ImportHAR(raw, HARImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if second.Imported != 0 || second.Skipped != 2 {
		t.Fatalf("re-import = %+v, want all skipped", second)
	}

	doc, meta, err := tr.ExportHAR(PageQuery{}, ids, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if meta.Exported != 2 {
		t.Fatalf("exported %d, want 2", meta.Exported)
	}
	exported, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	fresh := openTestTraffic(t)
	res, err := fresh.ImportHAR(exported, HARImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 2 {
		t.Fatalf("re-import into a fresh store = %+v", res)
	}
	rows, _, err = fresh.Page(PageQuery{}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		got[r.ID] = true
	}
	for _, id := range ids {
		if !got[id] {
			t.Fatalf("round-trip lost id %q; got %v", id, got)
		}
	}
}

// TestHARImportRefusesOversizedDocument: the 32 MiB cap is refused before any
// parsing.
func TestHARImportRefusesOversizedDocument(t *testing.T) {
	tr := openTestTraffic(t)
	raw := bytes.Repeat([]byte(" "), int(DefaultHARMaxImportBytes)+1)
	if _, err := tr.ImportHAR(raw, HARImportOptions{}); !errors.Is(err, ErrHARTooLarge) {
		t.Fatalf("oversized HAR err = %v, want ErrHARTooLarge", err)
	}
}

// TestHARImportScopeChecksHosts: a refused host is reported per entry and is not
// stored; the rest of the document still imports.
func TestHARImportScopeChecksHosts(t *testing.T) {
	tr := openTestTraffic(t)
	raw := testHARDocument(t)
	res, err := tr.ImportHAR(raw, HARImportOptions{AllowHost: func(u *url.URL) error {
		if u.Hostname() == "api.example.test" {
			return errors.New("not in scope")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 0 || res.Failed != 2 || len(res.Errors) != 2 {
		t.Fatalf("scoped import = %+v", res)
	}
	if _, total, _ := tr.Page(PageQuery{}, 0, 10); total != 0 {
		t.Fatalf("refused entries were stored: %d rows", total)
	}
}

// TestHARImportRejectsInjectedHeaders: the ingest header validation is reused,
// so a crafted header name cannot forge extra capture lines.
func TestHARImportRejectsInjectedHeaders(t *testing.T) {
	tr := openTestTraffic(t)
	raw := []byte(`{"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[{
"startedDateTime":"2026-01-02T03:04:05Z",
"request":{"method":"GET","url":"https://api.example.test/","httpVersion":"HTTP/1.1",
"headers":[{"name":"X-Bad\r\nInjected","value":"1"}],"headersSize":-1,"bodySize":0},
"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"content":{"size":0,"mimeType":"text/plain"},"headersSize":-1,"bodySize":0},
"timings":{"send":-1,"wait":-1,"receive":-1}}]}}`)
	res, err := tr.ImportHAR(raw, HARImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 0 || res.Failed != 1 {
		t.Fatalf("injected header import = %+v", res)
	}
}
