package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
)

// withSetting writes a settings row and restores the prior state afterwards.
func withSetting(t *testing.T, m *Manager, key, value string) {
	t.Helper()
	prior, found, err := m.pg.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if found {
			_ = m.pg.SetSetting(key, prior)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
		}
	})
	if err := m.pg.SetSetting(key, value); err != nil {
		t.Fatal(err)
	}
}

// A worker whose claim was taken over is cancelled with AbortWorkClaimLost by
// the heartbeat, and it writes nothing: the intent stays owned by the new claimer.
func TestClaimHeartbeatCancelsLostClaim(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("claim lost", "one worker loses its lease", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "stale run"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	staleToken, err := task.Store.ClaimIntentToken(intentID, "worker-stale")
	if err != nil || staleToken == 0 {
		t.Fatalf("initial claim: token=%d err=%v", staleToken, err)
	}
	// Lease expiry lets a second worker take the intent over.
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET last_heartbeat_at = now() - ($2 * INTERVAL '1 second') WHERE id=$1`,
		intentID, db.IntentClaimTTL.Seconds()+1); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.ResetRunningIntents(); err != nil {
		t.Fatal(err)
	}
	freshToken, err := task.Store.ClaimIntentToken(intentID, "worker-live")
	if err != nil || freshToken == 0 {
		t.Fatalf("second claim: token=%d err=%v", freshToken, err)
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	stop := startClaimHeartbeat(task.Store, 10*time.Millisecond, "worker-stale", intentID, staleToken, cancel)
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("rejected heartbeat did not cancel the stale run")
	}
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "work_claim_lost" {
		t.Fatalf("cancellation code=%q ok=%v, want work_claim_lost", code, ok)
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "running" {
		t.Fatalf("intent after lost claim = %+v (err %v), want running under the new claimer", node, err)
	}
	if err := task.Store.SettleIntentClaim(intentID, freshToken, "done"); err != nil {
		t.Fatalf("the live claimer can no longer settle: %v", err)
	}
}

// ParkIntentForOperator pauses an intent that has no live worker through the
// normal pause path (reflections derived, planner woken).
func TestParkIntentForOperatorPausesWithoutLiveWork(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("operator park", "an ask timed out", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "waiting on a human"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if token, err := task.Store.ClaimIntentToken(intentID, "worker"); err != nil || token == 0 {
		t.Fatalf("claim: token=%d err=%v", token, err)
	}

	NewEngine(m).ParkIntentForOperator(task.ID, intentID)

	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "paused" {
		t.Fatalf("intent = %+v (err %v), want paused", node, err)
	}
	triggers := task.drainTriggers()
	if len(triggers) == 0 || triggers[0].Kind != "done" || triggers[0].IntentID != intentID {
		t.Fatalf("planner triggers = %+v, want a done trigger for intent %d", triggers, intentID)
	}
}

// Zero-progress stall breaker: two consecutive empty planner rounds park the
// task needs_operator; an active intent keeps the breaker from counting.
func TestZeroProgressStallParksTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	withSetting(t, m, settingPlannerStallRounds, "2")

	task, err := m.CreateTask("stalled plan", "nothing left to add", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(alwaysReadyAgents)
	before, err := task.Store.CountIntents()
	if err != nil {
		t.Fatal(err)
	}

	e.checkZeroProgress(task, false, nil, before)
	if status := task.lifecycleSnapshot().Status; status != "running" {
		t.Fatalf("task parked after one empty round (status %q), want running", status)
	}
	e.checkZeroProgress(task, false, nil, before)

	stored, err := m.PG().GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil {
		t.Fatalf("reload task: task=%v err=%v", stored, err)
	}
	if stored.Status != db.StatusNeedsOperator {
		t.Fatalf("status = %q, want %q", stored.Status, db.StatusNeedsOperator)
	}
	if !strings.Contains(stored.BlockedReason, "Planner stall") || !strings.Contains(stored.BlockedReason, "2 consecutive") {
		t.Fatalf("blocked_reason = %q, want the stall named", stored.BlockedReason)
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("stall breaker did not stop the task loops")
	}
}

// The stall breaker must not fire while an intent is still active.
func TestZeroProgressStallIgnoresActiveIntent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	withSetting(t, m, settingPlannerStallRounds, "2")

	task, err := m.CreateTask("active plan", "work in play", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddIntent(map[string]any{"summary": "still running"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(alwaysReadyAgents)
	before, err := task.Store.CountIntents()
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		e.checkZeroProgress(task, false, nil, before)
	}
	if status := task.lifecycleSnapshot().Status; status != "running" {
		t.Fatalf("status = %q, want running while an intent is active", status)
	}
}

// Idle watchdog: a stale idle task forces one planner round, then parks if it is
// still idle a full window later. A running intent (nothing open) is not idle.
func TestIdleWatchdogForcesThenParks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	withSetting(t, m, settingIdleWatchdogHeartbeats, "3")

	task, err := m.CreateTask("idle task", "open intents nobody claims", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "claimable"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(alwaysReadyAgents)
	window := 3 * plannerHeartbeatInterval(task)
	e.lastAct.Store(task.ID, time.Now().Add(-2*window).Unix())

	if got := e.idleWatchdog(task); got != "force" {
		t.Fatalf("first stale tick = %q, want force", got)
	}
	e.idleWatchdogAt.Store(task.ID, time.Now().Add(-window-time.Second).Unix())
	if got := e.idleWatchdog(task); got != "park" {
		t.Fatalf("second stale tick = %q, want park", got)
	}

	// A claimed (running) intent leaves no open intent: the task is busy, not idle.
	if token, err := task.Store.ClaimIntentToken(intentID, "worker"); err != nil || token == 0 {
		t.Fatalf("claim: token=%d err=%v", token, err)
	}
	if got := e.idleWatchdog(task); got != "" {
		t.Fatalf("watchdog on a task with a running intent = %q, want no action", got)
	}
}

func TestWatchdogAndStallSkipProviderUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	withSetting(t, m, settingPlannerStallRounds, "2")
	withSetting(t, m, settingIdleWatchdogHeartbeats, "3")

	idleTask, err := m.CreateTask("waiting for provider", "open intents nobody can run", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(idleTask.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(idleTask.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := idleTask.Store.AddIntent(map[string]any{"summary": "claimable"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	stalled, err := m.CreateTask("provider-empty frontier", "nothing to claim", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(stalled.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(stalled.ID, "running"); err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	window := 3 * plannerHeartbeatInterval(idleTask)
	e.lastAct.Store(idleTask.ID, time.Now().Add(-2*window).Unix())

	if got := e.idleWatchdog(idleTask); got != "" {
		t.Fatalf("watchdog on a provider-unavailable task = %q, want no action", got)
	}
	if _, ok := e.idleWatchdogAt.Load(idleTask.ID); ok {
		t.Fatal("watchdog recorded a forced-round marker for a provider-unavailable task")
	}
	before, err := stalled.Store.CountIntents()
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		e.checkZeroProgress(stalled, false, nil, before)
	}
	if status := stalled.lifecycleSnapshot().Status; status != "running" {
		t.Fatalf("stall breaker parked a provider-unavailable task (status %q), want running", status)
	}
	if _, ok := e.stallRounds.Load(stalled.ID); ok {
		t.Fatal("stall breaker kept a counter for a provider-unavailable task")
	}
}

// alwaysReadyAgents makes a task's provider look available without a real LLM.
func alwaysReadyAgents(*Task) (*agent.Planner, *agent.Worker) {
	return &agent.Planner{}, &agent.Worker{}
}

func TestReconcileReopensProviderBlockedIntents(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("quota recovery", "provider comes back", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "blocked by quota"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentBlockedReason(intentID, db.IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	s := &Server{m: m, engine: e}

	// Provider still unavailable: reconciliation leaves the blocked intent alone.
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	s.reconcileConcurrency()
	if node, _ := task.Store.GetNode(intentID); node == nil || node.State != "blocked" {
		t.Fatalf("intent = %+v, want still blocked while the provider is unavailable", node)
	}

	// Provider ready again: reconciliation reopens it and wakes the planner.
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return &agent.Planner{}, &agent.Worker{}
	})
	s.reconcileConcurrency()
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("reload intent: node=%v err=%v", node, err)
	}
	if node.State != "open" || node.BlockedReason != "" {
		t.Fatalf("intent = %+v, want reopened (open, no blocked_reason)", node)
	}
	select {
	case <-task.notify:
	default:
		t.Fatal("reopening a provider-blocked intent did not wake the planner")
	}
}

// A planner-killed (stopped) intent ends a batch like any other, so its
// deterministic reflections must be derived too — otherwise a killed direction
// leaves no memory behind.
func TestKilledIntentDerivesReflections(t *testing.T) {
	_, s, task := newHintTestServer(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "killed direction"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(intentID, "kill-test")
	if err != nil || token == 0 {
		t.Fatalf("claim: token=%d err=%v", token, err)
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("read intent: node=%v err=%v", node, err)
	}
	// Enough tool calls to give the derivation a signal (no fact/finding yielded).
	for range 8 {
		nid := intentID
		if _, err := task.Store.AppendActivity(db.Activity{
			NodeID: &nid, Kind: "tool_use", Tool: "Bash", Summary: "curl -sS https://absent.example",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Three finished dispatches of one direction with no finding: the next
	// terminal intent must push the stagnation trigger to the planner.
	for i := range 3 {
		id, err := task.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("probe /login attempt %d", i)}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetNodeState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}

	started := make(chan struct{}, 1)
	prov := retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}}
	worker := agent.NewWorker(prov, "kill-test", s.m.dir, nil, 10000, 1)
	worker.SetNonStreaming(func() bool { return true })
	done := make(chan bool, 1)
	go func() {
		done <- s.engine.runIntent(context.Background(), task, "kill-test", worker, node, token, "", "")
	}()
	select {
	case <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("the run never reached the provider")
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.engine.KillWork(context.Background(), taskID, intentID, "drifted off scope"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the killed run did not settle")
	}
	if node, err := task.Store.GetNode(intentID); err != nil || node == nil || node.State != "stopped" {
		t.Fatalf("intent = %+v (err %v), want stopped", node, err)
	}
	reflections, err := s.m.PG().ListReflections(context.Background(), taskID, nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "intent:" + strconv.FormatInt(intentID, 10) + ":"
	foundReflection := false
	for _, r := range reflections {
		if strings.HasPrefix(r.DedupeKey, prefix) {
			foundReflection = true
			break
		}
	}
	if !foundReflection {
		t.Fatalf("no reflection derived for the killed intent (want key prefix %q, got %d reflections)", prefix, len(reflections))
	}
	stagnation := false
	for _, ev := range task.drainTriggers() {
		if ev.Kind == "stagnation" && ev.Count >= 3 {
			stagnation = true
		}
	}
	if !stagnation {
		t.Fatal("a finished intent did not push the repeated-direction stagnation trigger")
	}
}
