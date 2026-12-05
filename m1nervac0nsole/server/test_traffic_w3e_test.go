package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

func w3eTask(t *testing.T, s *Server) int64 {
	t.Helper()
	task, err := s.m.CreateTaskWithOptions("w3e traffic", "traffic tooling", db.TaskCreateOptions{Name: "w3e traffic"})
	if err != nil {
		t.Skipf("task creation unavailable (%v)", err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(id) })
	return id
}

func w3eHAR(t *testing.T) string {
	t.Helper()
	return `{"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[{
"startedDateTime":"2026-01-02T03:04:05Z",
"request":{"method":"GET","url":"http://api.example.test/","httpVersion":"HTTP/1.1","headers":[],"headersSize":-1,"bodySize":0},
"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"content":{"size":2,"mimeType":"text/plain","text":"ok"},"headersSize":-1,"bodySize":2},
"timings":{"send":-1,"wait":-1,"receive":-1}}]}}`
}

// TestTrafficHARImportIsScopedAndExports: import refuses a host the task has no
// grant for, accepts it once the grant exists, and exports the imported entry.
func TestTrafficHARImportIsScopedAndExports(t *testing.T) {
	s, _ := ingestServer(t)
	taskID := w3eTask(t, s)

	call := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(w3eHAR(t)))
		w := httptest.NewRecorder()
		s.importTrafficHAR(w, r)
		return w
	}
	w := call("/api/traffic/har/import?task_id=" + strconv.FormatInt(taskID, 10))
	if w.Code != http.StatusOK {
		t.Fatalf("import status %d: %s", w.Code, w.Body)
	}
	var refused struct {
		Imported int `json:"imported"`
		Failed   int `json:"failed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &refused); err != nil {
		t.Fatal(err)
	}
	if refused.Imported != 0 || refused.Failed != 1 {
		t.Fatalf("unscoped import = %+v, want the host refused", refused)
	}

	if _, err := s.m.pg.Exec(`INSERT INTO task_scope_rules(task_id,effect,pattern,note,authorized) VALUES($1,'include','api.example.test','w3e',true)`, taskID); err != nil {
		t.Fatal(err)
	}
	w = call("/api/traffic/har/import?task_id=" + strconv.FormatInt(taskID, 10))
	if w.Code != http.StatusOK {
		t.Fatalf("scoped import status %d: %s", w.Code, w.Body)
	}
	var imported struct {
		Imported int `json:"imported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imported); err != nil {
		t.Fatal(err)
	}
	if imported.Imported != 1 {
		t.Fatalf("scoped import = %+v", imported)
	}

	rows, _, err := s.m.Traffic().Page(parseTrafficPageQuery(nil), 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("stored rows = %d, err %v", len(rows), err)
	}
	er := httptest.NewRequest(http.MethodGet, "/api/traffic/har/export?ids="+rows[0].ID, nil)
	ew := httptest.NewRecorder()
	s.exportTrafficHAR(ew, er)
	if ew.Code != http.StatusOK {
		t.Fatalf("export status %d: %s", ew.Code, ew.Body)
	}
	var doc struct {
		Log struct {
			Version string `json:"version"`
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(ew.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Log.Version != "1.2" || len(doc.Log.Entries) != 1 || doc.Log.Entries[0].Request.URL != "http://api.example.test/" {
		t.Fatalf("exported HAR = %s", ew.Body)
	}
}

// TestTrafficReplayRequiresTaskAndScope: replay without a task is refused (no
// session), and a destination outside the task scope is refused before sending.
func TestTrafficReplayRequiresTaskAndScope(t *testing.T) {
	s, _ := ingestServer(t)
	taskID := w3eTask(t, s)
	tr := s.m.Traffic()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('w3e-out',1,'blocked.example.test','GET','/','http://blocked.example.test/','200','text/plain',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES('w3e-out','GET / HTTP/1.1\nHost: blocked.example.test\n',x'','HTTP/1.1 200 OK\n',x'')`); err != nil {
		t.Fatal(err)
	}

	replay := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/traffic/replay", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.replayTraffic(w, r)
		return w
	}
	w := replay(`{"id":"w3e-out"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "task_id is required") {
		t.Fatalf("replay without task = %d %s", w.Code, w.Body)
	}
	w = replay(`{"id":"w3e-out","task_id":` + strconv.FormatInt(taskID, 10) + `}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "outside the task scope") {
		t.Fatalf("out-of-scope replay = %d %s", w.Code, w.Body)
	}
}

// TestTrafficRewriteRuleHandlers: create stores disabled, toggle enables it in
// the running snapshot, update validates, delete removes it.
func TestTrafficRewriteRuleHandlers(t *testing.T) {
	s, _ := ingestServer(t)
	tr := s.m.Traffic()

	r := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", strings.NewReader(`{"name":"hdr","enabled":true,"match_host":"api.example.test","set_headers":{"X-Test":"1"}}`))
	w := httptest.NewRecorder()
	s.createTrafficRewriteRule(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var created struct {
		ID      int64 `json:"id"`
		Enabled bool  `json:"enabled"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.ID == 0 || created.Enabled {
		t.Fatalf("created = %s (%v)", w.Body, err)
	}

	tr2 := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules/"+strconv.FormatInt(created.ID, 10)+"/toggle", strings.NewReader(`{"enabled":true}`))
	tr2.SetPathValue("id", strconv.FormatInt(created.ID, 10))
	tw := httptest.NewRecorder()
	s.toggleTrafficRewriteRule(tw, tr2)
	if tw.Code != http.StatusOK {
		t.Fatalf("toggle = %d %s", tw.Code, tw.Body)
	}
	rules, err := tr.RewriteRules()
	if err != nil || len(rules) != 1 || !rules[0].Enabled {
		t.Fatalf("rules after toggle = %+v, err %v", rules, err)
	}

	bad := httptest.NewRequest(http.MethodPatch, "/api/traffic/rewrite-rules/"+strconv.FormatInt(created.ID, 10), strings.NewReader(`{"name":"hdr","match_host":"api.example.test","remove_headers":["bad name"]}`))
	bad.SetPathValue("id", strconv.FormatInt(created.ID, 10))
	bw := httptest.NewRecorder()
	s.updateTrafficRewriteRule(bw, bad)
	if bw.Code != http.StatusBadRequest {
		t.Fatalf("invalid update = %d %s", bw.Code, bw.Body)
	}

	del := httptest.NewRequest(http.MethodDelete, "/api/traffic/rewrite-rules/"+strconv.FormatInt(created.ID, 10), nil)
	del.SetPathValue("id", strconv.FormatInt(created.ID, 10))
	dw := httptest.NewRecorder()
	s.deleteTrafficRewriteRule(dw, del)
	if dw.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", dw.Code, dw.Body)
	}
	if rules, _ := tr.RewriteRules(); len(rules) != 0 {
		t.Fatalf("rules after delete = %+v", rules)
	}
}
