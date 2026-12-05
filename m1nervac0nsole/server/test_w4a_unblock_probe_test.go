package server

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// actoolResult is the small part of an actool.Result these tests assert on.
type actoolResult struct {
	isError bool
	text    string
}

// report_blocked must refuse an unblock_probe the task's authorized scope does
// not cover before parking the task, and store an authorized one with the block.
func TestReportBlockedValidatesUnblockProbeScope(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := newFixtureServer(t, m)
	task, err := m.CreateTask("probe scope", "unblock when the listener is up", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := mustTaskID(t, task.ID)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PG().Exec(`INSERT INTO task_scope_rules(task_id,effect,pattern,note,authorized)
VALUES($1,'include','127.0.0.1','w4a probe',true)`, tid); err != nil {
		t.Fatal(err)
	}

	call := func(host string, port int) (actoolResult, error) {
		ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid, ExplorationID: task.ExpID})
		input, err := json.Marshal(map[string]any{
			"reason":          "the service never came back after the reboot",
			"operator_action": "start the authorized listener and confirm it accepts connections",
			"unblock_probe":   map[string]any{"kind": "tcp", "host": host, "port": port},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := s.toolReportBlocked().Call(ctx, input, nil)
		return actoolResult{isError: res.IsError, text: res.Flatten()}, err
	}

	if got, err := call("127.0.0.2", 22); err != nil || !got.isError || !strings.Contains(got.text, "scope") {
		t.Fatalf("out-of-scope probe result = %+v err=%v, want a scope refusal", got, err)
	}
	if status := m.TaskStatus(task.ID); status != "running" {
		t.Fatalf("status after refused probe = %q, want running (nothing parked)", status)
	}
	var raw *string
	if err := m.PG().QueryRow(`SELECT unblock_probe::text FROM tasks WHERE id=$1`, tid).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != nil {
		t.Fatalf("unblock_probe stored after refusal: %q", *raw)
	}

	if got, err := call("127.0.0.1", 65001); err != nil || got.isError {
		t.Fatalf("in-scope probe result = %+v err=%v, want a parked task", got, err)
	}
	stored, err := m.PG().GetTask(tid)
	if err != nil || stored == nil || stored.Status != db.StatusNeedsOperator {
		t.Fatalf("task after in-scope probe = %+v err=%v, want needs_operator", stored, err)
	}
	if err := m.PG().QueryRow(`SELECT unblock_probe::text FROM tasks WHERE id=$1`, tid).Scan(&raw); err != nil || raw == nil {
		t.Fatalf("unblock_probe not stored (err=%v)", err)
	}
	var p db.UnblockProbe
	if err := json.Unmarshal([]byte(*raw), &p); err != nil || p.Host != "127.0.0.1" || p.Port != 65001 {
		t.Fatalf("stored probe = %+v err=%v", p, err)
	}
}

// The auto-resume watcher must resume a needs_operator task once an authorized
// TCP listener answers, exactly like the operator resume path, while the setting
// being off or the probe still failing changes nothing.
func TestAutoResumeProbe(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := newFixtureServer(t, m)
	task, err := m.CreateTask("auto resume", "resume when the listener is up", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		_ = m.PG().SetSetting(settingAutoResumeProbe, "false")
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	})
	if _, err := m.PG().Exec(`INSERT INTO task_scope_rules(task_id,effect,pattern,note,authorized)
VALUES($1,'include','127.0.0.1','w4a probe',true)`, tid); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	park := func(port int) {
		probe := &db.UnblockProbe{Kind: db.UnblockProbeTCP, Host: "127.0.0.1", Port: port}
		if err := m.PG().SetNeedsOperatorProbe(tid, "waiting for the listener", probe); err != nil {
			t.Fatal(err)
		}
		if err := m.SetTaskStatus(task.ID, db.StatusNeedsOperator); err != nil {
			t.Fatal(err)
		}
	}
	park(port)

	// Off: the live listener is not enough.
	if err := m.PG().SetSetting(settingAutoResumeProbe, "false"); err != nil {
		t.Fatal(err)
	}
	s.probeBlockedTasks(context.Background())
	if got := m.TaskStatus(task.ID); got != db.StatusNeedsOperator {
		t.Fatalf("status with the watcher off = %q, want needs_operator", got)
	}

	// Failing probe: the listener is closed, state must not change.
	ln.Close()
	if err := m.PG().SetSetting(settingAutoResumeProbe, "true"); err != nil {
		t.Fatal(err)
	}
	s.probeBlockedTasks(context.Background())
	if got := m.TaskStatus(task.ID); got != db.StatusNeedsOperator {
		t.Fatalf("status after a failed probe = %q, want needs_operator", got)
	}

	// Success: the listener is up, the task resumes and the probe is cleared.
	ln2, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Skipf("port %d is not reusable (%v)", port, err)
	}
	defer ln2.Close()
	park(port)
	s.probeBlockedTasks(context.Background())
	stored, err := m.PG().GetTask(tid)
	if err != nil || stored == nil || stored.Status != "running" {
		t.Fatalf("task after a successful probe = %+v err=%v, want running", stored, err)
	}
	probes, err := m.PG().UnblockProbes()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := probes[tid]; ok {
		t.Fatal("unblock_probe survived the resume")
	}
	feed, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	announced := false
	for _, a := range feed {
		if strings.Contains(a.Summary, "auto-resume") && strings.Contains(a.Summary, "resumed") {
			announced = true
			break
		}
	}
	if !announced {
		t.Fatalf("no activity row announced the auto-resume (%d rows)", len(feed))
	}
}
