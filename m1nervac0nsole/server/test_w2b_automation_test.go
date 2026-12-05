package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/execbox"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/netpolicy"
	actool "github.com/structuredstanza/norma/tool"
)

// persistManifestTOML prints one line the fake executor returns and declares a
// subdomain target plus an HTTP port fact, so a run's parsed rows are exactly
// what insert_assets / record_fact must persist.
const persistManifestTOML = `
id = "fixture-persist"
name = "Fixture persist"
description = "proves run_tool persists its parsed rows"
category = "recon"
accepts = ["domain"]
requires = ["bash"]

[command]
program = "bash"
args = ["-c", "printf 'hidden\n'"]
timeout_seconds = 30

[emit]
parser = "lines"
fields = ["value"]

[[emit.targets]]
kind = "subdomain"
value = "{{ record.value }}"

[[emit.facts]]
kind = "port"
data = { port = "80", service = "http" }
`

// rateManifestTOML declares a throughput parameter with a manifest default, so
// the injected speed-profile value is visible in the argv.
const rateManifestTOML = `
id = "fixture-rate"
name = "Fixture rate"
description = "proves the rate default is injected only when omitted"
category = "web"
accepts = ["domain"]
requires = ["bash"]

[params]
threads = { type = "number", label = "Threads", default = "50" }

[command]
program = "bash"
args = ["-c", "printf 'ok\n'", "{{ params.threads }}"]
timeout_seconds = 30

[limits]
param = "threads"
unit = "threads"

[emit]
parser = "lines"
fields = ["value"]
`

// w2bServer is a Server on a real manager with one task, so run_tool's task
// paths (scope check, persistence) are exercised.
func w2bServer(t *testing.T, toml string) (*Server, *db.DB, *Task) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		pg.Close()
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("w2b run_tool", "persist emitted rows", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id %q: %v", task.ID, err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(tid) })
	s, _ := fixtureServer(t, toml)
	s.m = m
	return s, pg, task
}

// w2bTaskID is the numeric registry id of a manager task.
func w2bTaskID(t *testing.T, task *Task) int64 {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("task id %q: %v", task.ID, err)
	}
	return id
}

// runToolCtx is one worker-shaped run context: the task, a session, and the
// task's run info.
func runToolCtx(taskID int64) context.Context {
	sess := netpolicy.Session{ID: "w2b-run", TaskID: taskID, Purpose: netpolicy.PurposeTesting, Revision: 1}
	return execbox.WithSession(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID}), sess)
}

// run_tool persists the parsed assets and facts through the same paths the
// model's tools use, and says so; turning the setting off leaves them parsed
// only.
func TestRunToolPersistsEmittedRowsPG(t *testing.T) {
	s, pg, task := w2bServer(t, persistManifestTOML)
	tid := w2bTaskID(t, task)
	f := installFakeClient(t)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingToolResultsAutoPersist) })

	target := fmt.Sprintf("persist-%d.example", tid)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM assets WHERE domain=$1`, target) })
	f.stdout = target + "\n"
	res := callRunTool(t, s, runToolCtx(tid), "fixture-persist", target)
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("run_tool failed: %q", text)
	}
	if !strings.Contains(text, "persisted: 1 asset(s), 1 new fact(s)") {
		t.Fatalf("run_tool does not say what it persisted: %q", text)
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type='subdomain' AND domain=$1`, target).Scan(&n); err != nil || n != 1 {
		t.Fatalf("persisted asset count = %d err=%v", n, err)
	}
	facts, err := pg.Exploration(task.ExpID).ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, node := range facts {
		var p map[string]any
		_ = json.Unmarshal(node.Payload, &p)
		if summary, _ := p["summary"].(string); strings.Contains(summary, "service=http") {
			found = p["source"] == "tool_output" && p["origin"] == "run_tool"
		}
	}
	if !found {
		t.Fatalf("the emitted fact was not persisted with source/origin: %v", len(facts))
	}

	// Off: parsed, not persisted, and the output says why.
	if err := pg.SetBool(settingToolResultsAutoPersist, false); err != nil {
		t.Fatal(err)
	}
	skipped := fmt.Sprintf("skip-%d.example", tid)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM assets WHERE domain=$1`, skipped) })
	f.stdout = skipped + "\n"
	res = callRunTool(t, s, runToolCtx(tid), "fixture-persist", skipped)
	if !strings.Contains(res.Flatten(), "not persisted: tool_results_auto_persist is off") {
		t.Fatalf("off run does not explain the missing persistence: %q", res.Flatten())
	}
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1`, skipped).Scan(&n); err != nil || n != 0 {
		t.Fatalf("asset persisted with the setting off: %d err=%v", n, err)
	}
}

// The manifest's throughput parameter is filled from the task's speed profile
// when the model omitted it, and never replaces an explicit value.
func TestRunToolRateDefaultInjectedPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	live, err := m.CreateTaskWithOptions("w2b rate", "rate default", db.TaskCreateOptions{SpeedProfile: db.SpeedProfileStealth})
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseInt(live.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.PG().DeleteTask(tid) })

	s, _ := fixtureServer(t, rateManifestTOML)
	s.m = m
	f := installFakeClient(t)
	f.stdout = "ok\n"
	target := fmt.Sprintf("rate-%s.example", live.ID)

	callRunTool(t, s, runToolCtx(tid), "fixture-rate", target)
	spec, _, ok := f.last()
	if !ok || len(spec.Argv) < 4 || spec.Argv[len(spec.Argv)-1] != "2" {
		t.Fatalf("omitted rate param argv = %v, want the stealth thread count 2 last", spec.Argv)
	}

	raw, _ := json.Marshal(map[string]any{"tool": "fixture-rate", "target": target, "params": map[string]any{"threads": 9}})
	if _, err := s.toolRunManifest().Call(runToolCtx(tid), raw, &actool.ToolContext{}); err != nil {
		t.Fatal(err)
	}
	spec, _, ok = f.last()
	if !ok || len(spec.Argv) < 4 || spec.Argv[len(spec.Argv)-1] != "9" {
		t.Fatalf("explicit rate param argv = %v, want 9 kept", spec.Argv)
	}
}

// The recon chain is off by default, and when on it runs httpx then whatweb
// once per host:port per task.
func TestReconChainOffByDefaultAndBounded(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer pg.Close()
	task, err := pg.CreateTask("w2b recon chain", "chain one http service", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingReconChainEnabled) })

	s := &Server{m: &Manager{pg: pg}}
	resetReconChains()
	t.Cleanup(func() { resetReconChains() })

	var mu sync.Mutex
	var calls []string
	reconChainRun = func(_ context.Context, _ *Server, tool, target string) error {
		mu.Lock()
		calls = append(calls, tool+" "+target)
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() { reconChainRun = nil })

	s.observeOpenWebPort(context.Background(), task.ID, "10.9.9.9", 8080)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	if len(calls) != 0 {
		t.Fatalf("recon chain ran with the setting off: %v", calls)
	}
	mu.Unlock()

	if err := pg.SetBool(settingReconChainEnabled, true); err != nil {
		t.Fatal(err)
	}
	s.observeOpenWebPort(context.Background(), task.ID, "10.9.9.9", 8080)
	s.observeOpenWebPort(context.Background(), task.ID, "10.9.9.9", 8080) // deduped
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(calls) >= 2
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	got := append([]string(nil), calls...)
	mu.Unlock()
	want := []string{"httpx http://10.9.9.9:8080", "whatweb http://10.9.9.9:8080"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("chain calls = %v, want %v (once, in order)", got, want)
	}
}
