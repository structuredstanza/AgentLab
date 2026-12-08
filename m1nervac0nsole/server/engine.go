package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/intercept"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/llmrec"
	"github.com/structuredstanza/norma/harness"
	"github.com/structuredstanza/norma/llm"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,parent exploration does not exist)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error (provider/API failure: transient retries at the LLM layer exhausted, or the stream was cut off mid-way after it had already started)
// The work that ends this way is neither "tried but not finished" nor a real failure, but external turbulence. By default it would be treated as a permanent
// blocked, which would waste an intent, so here this terminal state is re-run a few extra times, backing off between each run to give
// the provider time to recover. If it is paused, stopped, or cancelled during a retry, it immediately yields to the corresponding branch handling.
const (
	modelErrorRetries      = 2               // Number of extra retries after model_error gives up
	modelErrorRetryBackoff = 3 * time.Second // Backoff before each retry
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// User-facing errors from intent control and intervention. For the paused-state
// conflict, both paths use errIntentCtrlStateConflictFmt from task_control.go.
const (
	errWorkControlNoRunningWorkFmt = "%w: no running Worker for intent %d (it may have already stopped or not yet been assigned)"
	errWorkControlBusyFmt          = "%w: intent %d already has a %s control in progress"
	errWorkControlWaitFmt          = "An error occurred while waiting for intent %d to complete its %s wrap-up: %w"
	errDetachedWorkerNotReady      = "Worker is not ready yet"
)

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	goalFP   sync.Map // taskID -> string (sorted open-goal ids joined)
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records
	budgets  sync.Map // taskID -> *budgetEntry, hierarchical token/turn ledger (opt-in)

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu       sync.Mutex
	runtimes        map[string]*taskRuntime
	retiredRuntimes map[string][]*taskRuntime

	// compactions run out-of-band from planner rounds (surviving Pause), but must
	// cancel immediately when a task is deleted or the process shuts down.
	compactionMu     sync.Mutex
	compactionCtx    map[string]context.Context
	compactionCancel map[string]context.CancelCauseFunc

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// Zero-progress stall breaker: taskID -> consecutive rounds that added no
	// intent and left no active intent. Idle watchdog: taskID -> unix time the
	// forced round was fired. Stagnation: taskID+direction -> already announced.
	stallRounds    sync.Map
	idleWatchdogAt sync.Map
	stagFired      sync.Map

	// Task-level timeouts (see docs/\u4efb\u52a1\u7ea7\u8d85\u65f6\u4e0e\u6536\u5c3e\u8bbe\u8ba1.md):
	settling     sync.Map // taskID -> bool, whether the task has entered the wind-down sequence (stop dispatching/claiming new intents)
	stamped      sync.Map // taskID -> bool, whether first_run_at has been stamped (stamped only once per process)
	inflight     sync.Map // taskID -> *int64, counter of in-flight planner.Plan + worker.Execute calls (used for drain)
	coordStarted sync.Map // taskID -> bool, whether the deadline coordinator has been started (deduplicates Run/reload)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool
	// intentCancel runs the operator cancel path (Server.applyIntentControl) for an
	// intent that has no running work, so kill_work reuses that deletion semantics
	// instead of growing a second one. Wired once by New; nil → kill_work reports
	// that no work is running.
	intentCancel func(ctx context.Context, t *Task, intentID int64, reason string) error
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel   context.CancelCauseFunc
	done     chan error
	finished chan struct{} // closed once the worker has settled its final state (after done is sent)
	action   string        // user action: pause | cancel
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, new(int64))
	return int(atomic.AddInt64(v.(*int64), 1))
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.cancelCompaction(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.cancelCompaction(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	retired := e.retiredRuntimes[taskID]
	delete(e.retiredRuntimes, taskID)
	e.runtimeMu.Unlock()
	for _, old := range retired {
		old.cancel()
		old.wg.Wait()
	}
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.goalFP.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.budgets.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.stallRounds.Delete(taskID)
	e.idleWatchdogAt.Delete(taskID)
	e.stagFired.Range(func(k, _ any) bool {
		if s, ok := k.(string); ok && strings.HasPrefix(s, taskID+"\x00") {
			e.stagFired.Delete(k)
		}
		return true
	})
	e.settling.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// stopTaskRuntime cancels and detaches a terminal task's long-lived loops and
// deadline session so idle goroutines and gateway sessions are released immediately,
// while retaining the runtime in retiredRuntimes for StopTask's join barrier.
func (e *Engine) stopTaskRuntime(t *Task) {
	if t == nil {
		return
	}
	e.runtimeMu.Lock()
	if !isTerminalStatus(t.lifecycleSnapshot().Status) {
		e.runtimeMu.Unlock()
		return
	}
	rt := e.runtimes[t.ID]
	if rt != nil {
		rt.cancel()
		delete(e.runtimes, t.ID)
		e.retiredRuntimes[t.ID] = append(e.retiredRuntimes[t.ID], rt)
	}
	e.started.Delete(t.ID)
	e.coordStarted.Delete(t.ID)
	e.runtimeMu.Unlock()
}

func (e *Engine) compactionContext(parent context.Context, taskID string) context.Context {
	e.deleteMu.RLock()
	deleting := e.IsDeleting(taskID)
	e.deleteMu.RUnlock()
	if deleting {
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortTaskDeleted)
		return c
	}
	e.compactionMu.Lock()
	defer e.compactionMu.Unlock()
	if c := e.compactionCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.compactionCtx[taskID] = c
	e.compactionCancel[taskID] = cancel
	return c
}

func (e *Engine) cancelCompaction(taskID string, cause error) {
	e.compactionMu.Lock()
	if cancel := e.compactionCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	delete(e.compactionCancel, taskID)
	delete(e.compactionCtx, taskID)
	e.compactionMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it. The context carries the backend-issued
// session every planner.Plan and worker.Execute under it runs in, so a process
// a tool starts belongs to this task's boundary and no other.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	// The session hangs off the task's own cancellable context, not parent: a
	// pause cancels this one long before parent ends, and the credential must
	// die with it or every pause/resume leaks one.
	base, cancel := context.WithCancelCause(parent)
	c := taskSessionContext(base, e.m, taskID)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// pg returns the store sessions are issued from, or nil when the engine runs
// without one (tests, and the pre-startup window).
func (e *Engine) pg() *db.DB {
	if e.m == nil {
		return nil
	}
	return e.m.pg
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	e := &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}, retiredRuntimes: map[string][]*taskRuntime{},
		compactionCtx: map[string]context.Context{}, compactionCancel: map[string]context.CancelCauseFunc{}}
	// Tool RAG is a projection of the already-bound tool list; it reads its
	// setting per run through this hook (off by default).
	agent.SetToolRAGConfig(func() (bool, int) { return e.settingBool(settingToolRAG, false), e.settingInt(settingToolRAGTopK, defaultToolRAGTopK) })
	return e
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1), finished: make(chan struct{})}
	e.workMu.Unlock()
}

// HasRunningWork reports whether the task has a planner or worker call in
// flight, so the browser reaper does not close a page under a running intent.
// e.work is keyed by intent, not task, so the per-task in-flight counter is the
// signal: it wraps exactly the planner.Plan / worker.Execute window that
// registers the work entry.
func (e *Engine) HasRunningWork(taskID string) bool {
	v, ok := e.inflight.Load(taskID)
	return ok && atomic.LoadInt64(v.(*int64)) > 0
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	e.workMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) {
		run.done <- err
		close(run.finished)
	}
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf(errWorkControlNoRunningWorkFmt, errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf(errWorkControlBusyFmt, errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf(errWorkControlWaitFmt, intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf(errWorkControlWaitFmt, intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	changed, err := store.CompareAndSetIntentState(intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		// This CAS conflict error is only used inside runIntent (lines 989~1156 below), and that function returns a bool
		// The error is either logged with log.Printf or used only for flow control, so it does not appear in the HTTP response or the agent
		// Since this does not go out through the tool (actool), it is log-like (Z2) in nature, so the original text is preserved.
		return fmt.Errorf("%w: intent %d is no longer in %s state", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// intentStateWrite is transitionIntentState behind a package variable so a test
// can inject a transient database failure; production always uses the real writer.
var intentStateWrite = transitionIntentState

const (
	intentStateWriteAttempts = 3
	intentStateWriteBackoff  = 200 * time.Millisecond
)

// retryIntentWrite runs an intent-state write, retrying a transient error a bounded
// number of times so a phantom running intent cannot survive it. A compare-and-set
// conflict is final: the intent already moved, and retrying cannot win.
func retryIntentWrite(write func() error) error {
	var err error
	for attempt := 1; attempt <= intentStateWriteAttempts; attempt++ {
		if err = write(); err == nil || errors.Is(err, db.ErrIntentStateConflict) || errors.Is(err, db.ErrIntentClaimLost) {
			return err
		}
		if attempt < intentStateWriteAttempts {
			log.Printf("[worker] intent state write failed (attempt %d/%d): %v", attempt, intentStateWriteAttempts, err)
			time.Sleep(intentStateWriteBackoff * time.Duration(attempt))
		}
	}
	return err
}

// setIntentState persists one intent state change and announces it on the task's
// activity stream. Without the announcement a viewer only learns that an intent
// finished from the next unrelated event (usually the planner wake), so the graph
// shows a finished intent as running until then.
func (e *Engine) setIntentState(t *Task, intentID int64, expected, state string) error {
	if err := retryIntentWrite(func() error {
		return intentStateWrite(t.Store, intentID, expected, state)
	}); err != nil {
		return err
	}
	id := intentID
	e.emitActivity(t, db.Activity{NodeID: &id, Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("intent #%d: %s -> %s", intentID, expected, state)})
	return nil
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	// SteerWork is wired as the steer_work tool of planner and mainagent (agent/tools.go), and the two
	// errors below are fed back to the agent as actool.Errorf(err.Error()), making them its brain input. Translating them
	// would change the input of the benchmarked agent and risk performance drift, so the original text is preserved.
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("The correction message cannot be empty")
	}
	e.workMu.Lock()
	defer e.workMu.Unlock()
	running := e.work[intentID] != nil
	if !running {
		return fmt.Errorf("intent %d has no running work (it may have ended or not been claimed)", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// It also handles continuing "idle turns"; see Stop.
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges is the number of idle-spin continuation runs for which this intent has been injected, capped at limit. Pointer: the harness holds
	// a value copy of steerHooks, so the count must share the same single instance.
	nudges *atomic.Int64
	// limit is the upper bound on idle-turn resumes, obtained from Engine.emptyTurnNudgeLimit(), based on the "empty response retry
	// parsed from the "times" setting. <=0 = no intervention (the user explicitly turned this layer off).
	limit int
	// label looks like "worker-1 · #42", used only for logging.
	label string
}

// The default number of resumes for idle turns (turns with only thinking, with neither body text nor tool calls), in line with the SDK empty-response retry
// kept consistent with the built-in default of the SDK empty-response retry (emptyResponseRetries in norma/llm/openai.go)——both layers share the same
// knob, so the behavior when unconfigured should also line up. See Engine.emptyTurnNudgeLimit for the resolution.
//
// Note that this number is the "total budget for one intent", not "how many times in a row": the harness's own stopHookActive
// already caps consecutive idle-turn nudges at one push. If the turn after that push is still idle, the Stop hook will not be called again, and the run
// simply wraps up; the budget is only refreshed once a real tool turn has occurred (norma/harness/query.go:534). So this
// This gate blocks the pathological loop of "tool → empty turn → nudge → tool → empty turn", so that it cannot exhaust the intent budget.
const defaultEmptyTurnNudges = 2

// emptyTurnNudge is the continuation instruction injected on an empty turn.
//
// From the harness's point of view, this kind of turn is a natural end (stop_reason=end_turn with no tool_use), and none of the five
// LLM retry layers apply — this is not an error; the model has "finished thinking but did not act". The SDK's empty-response retry also
// Out of reach: it checks for empty by whether an event was yield'ed, but the thinking delta itself is an event (norma/llm/openai.go
// SEThinkingDelta), so a thinking-only response does not count as empty. Moreover, that layer resends the entire prompt verbatim,
// for this kind of empty turn, which is determined by the shape of the context, a resend only makes the model think through it again. Here we instead append an instruction that lets it
// continue with the thinking it has already produced. Only when the input has changed is there a reason to expect a different behavior.
const emptyTurnNudge = "[Continuation reminder] Your previous turn produced only reasoning: no user-facing reply and no tool call. That turn made no progress. Continue with the next step you already identified: either call a tool or provide your conclusion. Do not repeat your reasoning."

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg, ok := h.drain(); ok {
		return true, "[Live planner correction] " + msg +
			"\n(This is the planner's immediate instruction for this intent. The tool call was not executed; adjust your next step accordingly. If this conflicts with your current plan, follow this instruction.)", nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// On top of the original semantics of guard, Stop adds a continuation for "idle turns": when the model outputs only thinking, with neither body text
// nor tool calls, the harness treats it as a natural finish and closes with an empty summary (ReasonCompleted + asst.Text() in query.go),
// ReasonCompleted + asst.Text()), so an intent that was not yet finished gets cut off midway. Injecting at this point
// a continuation instruction so the model can pick up from its existing thinking and keep going.
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// If inner has already decided to stop hard, or is already about to inject its own continuation message → respect that and do not stack on top of it.
	// limit<=0 = the user configured the "empty response retry count" as -1, which explicitly turns this layer off.
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] empty turn (thinking only, no text, no tools) reached the continuation limit of %d; allowing it to end", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] empty turn (thinking only, no text, no tools), injecting continuation instruction (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// SetIntentCancel wires the operator cancel path used when kill_work targets an
// intent that has no running work (open/queued/paused). Called once by New.
func (e *Engine) SetIntentCancel(fn func(ctx context.Context, t *Task, intentID int64, reason string) error) {
	e.intentCancel = fn
}

// KillWork stops one intent at the planner's request. An intent that has not
// started uses the same audited cancel path as the operator's stop tool.
func (e *Engine) KillWork(ctx context.Context, taskID, intentID int64, reason string) error {
	return e.killWorkWithin(ctx, taskID, intentID, reason, agent.AbortKilledByPlanner, workControlWaitTimeout)
}

func (e *Engine) killWorkByOperator(ctx context.Context, taskID, intentID int64, reason string) error {
	return e.killWorkWithin(ctx, taskID, intentID, reason, agent.AbortKilledByOperator, workControlWaitTimeout)
}

func (e *Engine) killWorkWithin(ctx context.Context, taskID, intentID int64, reason string, cause *agent.AbortCause, wait time.Duration) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run != nil {
		e.recordKillReason(taskID, intentID, reason)
		run.cancel(cause)
		return e.awaitWorkSettled(ctx, intentID, run, wait)
	}
	// These errors are fed back to the agent through actool.Errorf, as in SteerWork.
	if e.intentCancel == nil || e.m == nil {
		return fmt.Errorf("intent %d has no running work (it may have ended or not been claimed)", intentID)
	}
	t, ok := e.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return fmt.Errorf("task %d not found", taskID)
	}
	if err := e.intentCancel(ctx, t, intentID, reason); err != nil {
		return err
	}
	// The cancel path snapshots the intent state before deleting it. A worker can
	// claim the intent between that snapshot and the delete; the path then skips
	// ControlWork because its snapshot said "not running" and the worker would
	// keep running on a deleted intent. The delete is final (a claim only wins on
	// an open intent), so one re-check after it returns closes the window: any run
	// registered meanwhile is cancelled here.
	e.workMu.Lock()
	run = e.work[intentID]
	e.workMu.Unlock()
	if run != nil {
		e.recordKillReason(taskID, intentID, reason)
		run.cancel(cause)
		return e.awaitWorkSettled(ctx, intentID, run, wait)
	}
	return nil
}

// awaitWorkSettled blocks until the cancelled work has returned from Execute and
// written its final intent state (detachWork's completion). Execute's deferred
// Session.Close kills the session's background process groups before it returns,
// so a nil result proves the worker and its processes are gone. wait bounds it.
func (e *Engine) awaitWorkSettled(ctx context.Context, intentID int64, run *workExecution, wait time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-run.finished:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("stop of intent %d was requested but not confirmed: %w", intentID, ctx.Err())
	case <-timer.C:
		return fmt.Errorf("stop of intent %d was requested but the worker had not finished within %v; it is still winding down, check its state before assuming it stopped", intentID, wait)
	}
}

// recordKillReason puts the kill_work reason on the intent's activity
// trail. A running intent is marked stopped rather than deleted, so unlike the
// cancel path there is no delete_reason column to carry it.
func (e *Engine) recordKillReason(taskID, intentID int64, reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" || e.m == nil {
		return
	}
	t, ok := e.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return
	}
	e.emitActivity(t, db.Activity{NodeID: &intentID, Worker: "system", Kind: "text",
		Summary: "kill_work: " + reason})
}

// churnExhaustedThreshold is how many exhausted intents on one asset make a
// further variant of the same approach pointless.
const churnExhaustedThreshold = 3

// churnTrigger reports how many intents anchored to one asset ended exhausted,
// and whether that reached the threshold where the planner should change
// technique instead of re-issuing a variant.
func churnTrigger(refs []db.AssetRef) (int, bool) {
	n := 0
	for _, r := range refs {
		if r.Kind == db.KindIntent && r.State == "exhausted" {
			n++
		}
	}
	return n, n >= churnExhaustedThreshold
}

// notifyChurn pushes ONE trigger per asset per task once enough intents on that
// asset have ended exhausted, so the planner stops re-issuing the same approach.
func (e *Engine) notifyChurn(t *Task, intentID int64) {
	node, err := t.Store.GetNode(intentID)
	if err != nil || node == nil {
		return
	}
	var payload struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if json.Unmarshal(node.Payload, &payload) != nil {
		return
	}
	for _, assetID := range payload.AssetIDs {
		refs, err := t.Store.AssetRefs(assetID)
		if err != nil {
			continue
		}
		n, churn := churnTrigger(refs)
		if churn && t.markChurnFired(assetID) {
			t.NotifyChurn(assetID, n)
		}
	}
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// Display-only activity summaries do not carry a node_id, so the planner and
// get_worker_output do not select them as intent feedback.
const (
	goallessTaskDoneSummary = "All goals are achieved and the intents dispatched directly have finished, so the task is ending"
	plannerRoundSummaryFmt  = "Planning round %d"
)

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "In progress" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("No summary").
		// Everything needed to analyze the root cause goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK diagnostic query failed (store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK diagnostics: store.expID=%d task.ExpID=%d exploration exists=%v referencing task count=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s dropped activity record (cumulative #%d for this task) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		// Durable fallback: keep the step in the outbox and replay it on task
		// start / shutdown, so a transient write failure loses no trace.
		if enqErr := t.Store.EnqueueActivity(r, dropReason(err)); enqErr != nil {
			log.Printf("[activity] task %s outbox enqueue failed: %v", t.ID, enqErr)
		}
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s write succeeded on retry #%d (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s write failed (attempt %d/3, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	workers := e.m.Workers()
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 2+workers)
	e.deleteMu.RUnlock()
	// Replay activity rows a previous process (or a transient write failure)
	// left in the outbox, before new steps are emitted for this run.
	if n, ferr := t.Store.FlushActivityOutbox(); ferr != nil {
		log.Printf("[activity] task %s outbox replay failed: %v", t.ID, ferr)
	} else if n > 0 {
		log.Printf("[activity] task %s replayed %d queued activity rows", t.ID, n)
	}
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	runTaskRoutine(rt, func(loopCtx context.Context) { e.claimSweepLoop(loopCtx, t) })
	for i := 0; i < workers; i++ {
		name := fmt.Sprintf("work#%d", i+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name) })
	}
	e.startDeadlineCoordinator(ctx, t) // Task-level timeout timer (only when timeout>0; deduplicated)
	e.kickFirstRound(t)
}

// kickFirstRound wakes the planner once for a task that has no work in play.
// Only kick when there are no active intents at all (open/running/paused). For
// tasks with seed intents, the seed is already open, or it has already been
// claimed as running by the worker that was just started above — both cases
// count as "has work to do", so skip the first planner round; workers claim the
// seed intents directly and start running, then NotifyDone/heartbeat wakes the
// planner when they finish. A paused intent is waiting on a human, not stalled,
// so it skips the round too.
// ⚠️ Cannot use Frontier (it only counts open): worker claiming (open→running)
// races with this check and may kick by mistake. After an automatic restart
// recovery, there may also be only running intents left; these should be skipped
// too.
func (e *Engine) kickFirstRound(t *Task) {
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// plannerHeartbeatInterval resolves the task's planner heartbeat interval. db.CreateTask has already normalized
// (Anything below 600 is always raised to 600); a second floor check here guards against abnormal in-memory values.
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // Floor = default = 600 (10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer safely re-arms a Timer that may have already fired (standard Stop→drain→Reset pattern).
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// quietSkipEdge reports whether an edge-triggered planning round should be
// dropped (#79): the open-goal set is unchanged since the last completed round
// AND work is actually in flight (open or running intents). A paused intent is
// in play but not in flight, so a pause wake always gets its round.
// Fails open (false) on any store error: when in doubt, plan, preserving the
// pre-quiet-mode behavior.
func (e *Engine) quietSkipEdge(t *Task) bool {
	fp, err := t.Store.OpenGoalFingerprint()
	if err != nil {
		return false
	}
	if last, ok := e.goalFP.Load(t.ID); !ok || last != fp {
		return false
	}
	active, err := t.Store.HasOpenOrRunningIntent()
	return err == nil && active
}

// Wave-2 engine automations (read per run; 0 disables the behavior).
const (
	settingPlannerStallRounds     = "planner_stall_rounds"
	defaultPlannerStallRounds     = 2
	settingIdleWatchdogHeartbeats = "idle_watchdog_heartbeats"
	defaultIdleWatchdogHeartbeats = 3
	idleWatchdogParkReason        = "Idle watchdog: the task reported running with open intents but nothing in flight, and a forced planning round changed nothing; it cannot advance without operator input"
)

// settingInt resolves an integer settings row, falling back to def when the key
// is absent or unparseable and to 0 (disabled) when the engine has no store.
func (e *Engine) settingInt(key string, def int) int {
	pg := e.pg()
	if pg == nil {
		return 0
	}
	v, ok, err := pg.GetSetting(key)
	if err != nil {
		return 0
	}
	v = strings.TrimSpace(v)
	if !ok || v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func (e *Engine) zeroProgressLimit() int {
	return e.settingInt(settingPlannerStallRounds, defaultPlannerStallRounds)
}

// Wave-3 agent economics (read per run; off by default).
const (
	settingBudgetEnforce      = "budget_enforce"
	settingBudgetTaskTokens   = "budget_task_tokens"
	settingBudgetTaskTurns    = "budget_task_turns"
	settingBudgetIntentTokens = "budget_intent_tokens"
	settingBudgetIntentTurns  = "budget_intent_turns"
	settingToolRAG            = "tool_rag"
	settingToolRAGTopK        = "tool_rag_top_k"
	defaultToolRAGTopK        = 12
)

// settingBool resolves a boolean settings row, falling back to def when the key
// is absent or unparseable and to false when the engine has no store.
func (e *Engine) settingBool(key string, def bool) bool {
	pg := e.pg()
	if pg == nil {
		return false
	}
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return def
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return b
}

// budgetEntry is one task's ledger plus the one-time restore from llm_usage.
type budgetEntry struct {
	ledger *agent.BudgetLedger
	once   sync.Once
}

// budgetFor returns the task's ledger, creating it from settings on first use.
// It returns nil when budget_enforce is off or every dimension is unlimited.
func (e *Engine) budgetFor(t *Task) *budgetEntry {
	if t == nil {
		return nil
	}
	if !e.settingBool(settingBudgetEnforce, false) {
		e.budgets.Delete(t.ID)
		return nil
	}
	if v, ok := e.budgets.Load(t.ID); ok {
		return v.(*budgetEntry)
	}
	task := agent.NewBudget(int64(e.settingInt(settingBudgetTaskTokens, 0)), int64(e.settingInt(settingBudgetTaskTurns, 0)))
	intent := agent.NewBudget(int64(e.settingInt(settingBudgetIntentTokens, 0)), int64(e.settingInt(settingBudgetIntentTurns, 0)))
	ledger := agent.NewBudgetLedger(task, intent)
	if ledger == nil {
		return nil
	}
	actual, _ := e.budgets.LoadOrStore(t.ID, &budgetEntry{ledger: ledger})
	return actual.(*budgetEntry)
}

// syncBudget returns the task's ledger with lifetime spend restored from the
// llm_usage metering ledger. The ledger survives in memory; the restore runs
// once, so after a process restart the spend already on record is not lost.
func (e *Engine) syncBudget(t *Task) *agent.BudgetLedger {
	entry := e.budgetFor(t)
	if entry == nil {
		return nil
	}
	entry.once.Do(func() { entry.ledger.SyncSpent(e.llmUsageTotal(t.ID)) })
	return entry.ledger
}

// refreshBudget syncs the ledger with every llm_usage row written so far.
func (e *Engine) refreshBudget(t *Task) *agent.BudgetLedger {
	l := e.syncBudget(t)
	if l != nil {
		l.SyncSpent(e.llmUsageTotal(t.ID))
	}
	return l
}

// budgetBlocked reports whether the task can no longer afford the next run. It
// ends the task with a named, non-error stop once the ceiling is reached.
func (e *Engine) budgetBlocked(t *Task) bool {
	l := e.refreshBudget(t)
	if l == nil {
		return false
	}
	if st := l.State(); !st.Dispatch {
		e.finishTaskBudgetExhausted(t)
		return true
	}
	return false
}

// finishTaskBudgetExhausted ends a task whose token/turn budget is spent. It is
// a normal terminal stop (status done), not an error, and every running intent
// is cancelled with the named task-budget cause.
func (e *Engine) finishTaskBudgetExhausted(t *Task) {
	if t == nil || e.m == nil {
		return
	}
	log.Printf("[budget] task %s token/turn budget exhausted; stopping dispatch", t.ID)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "Task budget exhausted (token/turn ceiling reached); no new work is dispatched"})
	if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
		log.Printf("[budget] task %s failed to persist budget stop: %v", t.ID, err)
	} else if !won {
		log.Printf("[budget] task %s already terminal when the budget stop was written", t.ID)
	}
	e.cancelExec(t.ID, agent.AbortTaskBudgetExhausted)
	e.stopTaskRuntime(t)
}

// llmUsageTotal returns the task's lifetime spend from the always-on llm_usage
// ledger: tokens = input + output, turns = metered calls (one row per call).
// Errors read as zero so a metering gap never blocks scheduling.
func (e *Engine) llmUsageTotal(taskID string) agent.Spend {
	pg := e.pg()
	if pg == nil {
		return agent.Spend{}
	}
	var tokens, turns int64
	if err := pg.QueryRow(`SELECT COALESCE(SUM(input_tokens+output_tokens),0), COUNT(*) FROM llm_usage WHERE task_id=$1`, taskID).
		Scan(&tokens, &turns); err != nil {
		return agent.Spend{}
	}
	return agent.Spend{Tokens: tokens, Turns: turns}
}

// llmUsageSnapshot returns the task's lifetime spend and spend after sinceID in
// one query so budgetTick avoids two round-trips per tick.
func (e *Engine) llmUsageSnapshot(taskID string, sinceID int64) (total, since agent.Spend) {
	pg := e.pg()
	if pg == nil {
		return agent.Spend{}, agent.Spend{}
	}
	if err := pg.QueryRow(`SELECT
		COALESCE(SUM(input_tokens+output_tokens),0),
		COUNT(*),
		COALESCE(SUM(CASE WHEN id>$2 THEN input_tokens+output_tokens ELSE 0 END),0),
		COUNT(*) FILTER (WHERE id>$2)
		FROM llm_usage WHERE task_id=$1`, taskID, sinceID).
		Scan(&total.Tokens, &total.Turns, &since.Tokens, &since.Turns); err != nil {
		return agent.Spend{}, agent.Spend{}
	}
	return total, since
}

// llmUsageMaxID is the intent run's baseline: rows after it belong to this run.
func (e *Engine) llmUsageMaxID(taskID string) int64 {
	pg := e.pg()
	if pg == nil {
		return 0
	}
	var id int64
	if err := pg.QueryRow(`SELECT COALESCE(MAX(id),0) FROM llm_usage WHERE task_id=$1`, taskID).Scan(&id); err != nil {
		return 0
	}
	return id
}

func checkBudgetCancel(ledger *agent.BudgetLedger, meter *agent.IntentMeter, cancel context.CancelCauseFunc) bool {
	if ledger.State().HardExhausted {
		cancel(agent.AbortTaskBudgetExhausted)
		return true
	}
	if meter.Exhausted() {
		cancel(agent.AbortIntentBudgetExhausted)
		return true
	}
	return false
}

// budgetTick syncs the task ledger and the run meter from llm_usage, then
// cancels the run with a named cause once either ceiling is reached.
func (e *Engine) budgetTick(taskID string, ledger *agent.BudgetLedger, meter *agent.IntentMeter, since int64, cancel context.CancelCauseFunc) {
	total, sinceSpend := e.llmUsageSnapshot(taskID, since)
	ledger.SyncSpent(total)
	meter.SetSpent(sinceSpend)
	checkBudgetCancel(ledger, meter, cancel)
}

// startIntentBudgetWatch watches the task's in-memory BudgetLedger updates for
// instant exhaustion cancellation, backed by a low-frequency llm_usage fallback
// poll. The returned stop function ends the watcher.
func (e *Engine) startIntentBudgetWatch(ctx context.Context, taskID string, ledger *agent.BudgetLedger, meter *agent.IntentMeter, cancel context.CancelCauseFunc) func() {
	done := make(chan struct{})
	since := e.llmUsageMaxID(taskID)
	watchCh, unwatch := ledger.Watch()
	go func() {
		defer unwatch()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-watchCh:
				checkBudgetCancel(ledger, meter, cancel)
			case <-ticker.C:
				e.budgetTick(taskID, ledger, meter, since, cancel)
			}
		}
	}()
	return func() { close(done) }
}

// intentToolQuery is the tool-RAG retrieval query for one worker run: the goal
// plus the intent's one-line summary.
func intentToolQuery(goal string, intent *db.Node) string {
	q := strings.TrimSpace(goal)
	if intent != nil && len(intent.Payload) > 0 {
		var payload struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(intent.Payload, &payload) == nil {
			q += " " + strings.TrimSpace(payload.Summary)
		}
	}
	return strings.TrimSpace(q)
}

func (e *Engine) idleWatchdogLimit() int {
	return e.settingInt(settingIdleWatchdogHeartbeats, defaultIdleWatchdogHeartbeats)
}

// checkZeroProgress is the zero-progress stall breaker: after planner_stall_rounds
// consecutive planner rounds that added no intent and left no active intent, the
// task is parked needs_operator through the same path report_blocked uses, and
// the reason names the stall.
func (e *Engine) checkZeroProgress(t *Task, met bool, planErr error, intentsBefore int) {
	limit := e.zeroProgressLimit()
	if limit <= 0 || met || planErr != nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) ||
		!e.ReadyFor(t) {
		e.stallRounds.Delete(t.ID)
		return
	}
	if active, err := t.Store.HasActiveIntent(); err != nil || active {
		e.stallRounds.Delete(t.ID)
		return
	}
	intentsAfter, err := t.Store.CountIntents()
	if err != nil || intentsAfter > intentsBefore {
		e.stallRounds.Delete(t.ID)
		return
	}
	rounds := 1
	if v, ok := e.stallRounds.Load(t.ID); ok {
		rounds = v.(int) + 1
	}
	if rounds < limit {
		e.stallRounds.Store(t.ID, rounds)
		return
	}
	e.stallRounds.Delete(t.ID)
	e.parkTaskForOperator(t, fmt.Sprintf("Planner stall: %d consecutive planning rounds added no intent and left no active intent; the frontier is empty and this task cannot advance without operator input", rounds))
}

// idleWatchdog classifies a heartbeat tick on an apparently idle task. Returns
// "force" the first time a stale idle task is seen (that heartbeat round becomes
// the forced planning round), "park" once it is still idle a full window later,
// and "" while the task is not idle. Idle means: status running, nothing in
// flight, open intents still waiting to be claimed, and lastAct older than N
// planner heartbeats.
func (e *Engine) idleWatchdog(t *Task) string {
	limit := e.idleWatchdogLimit()
	if limit <= 0 || !e.ReadyFor(t) {
		// A task waiting for its LLM provider is not idle: reconcileConcurrency
		// reopens its quota/refusal-blocked intents when the provider returns.
		e.idleWatchdogAt.Delete(t.ID)
		return ""
	}
	window := time.Duration(limit) * plannerHeartbeatInterval(t)
	idle := t.lifecycleSnapshot().Status == "running" && e.inflightCount(t.ID) == 0
	if idle {
		if open, err := t.Store.CountOpenIntents(); err != nil || open == 0 {
			idle = false
		}
	}
	if !idle {
		e.idleWatchdogAt.Delete(t.ID)
		return ""
	}
	now := time.Now()
	if v, ok := e.idleWatchdogAt.Load(t.ID); ok {
		if now.Sub(time.Unix(v.(int64), 0)) < window {
			return ""
		}
		return "park"
	}
	if last := e.LastActivity(t.ID); last > 0 && now.Sub(time.Unix(last, 0)) < window {
		return ""
	}
	e.idleWatchdogAt.Store(t.ID, now.Unix())
	return "force"
}

// parkTaskForOperator hands a task the engine cannot advance to a human: it
// stops the loops like a pause, then persists needs_operator with the reason,
// mirroring what the planner's report_blocked tool does.
func (e *Engine) parkTaskForOperator(t *Task, reason string) {
	e.Pause(t.ID, agent.Causef("parked_for_operator", "The engine parked this task for the operator", "%s", reason))
	if n, err := strconv.ParseInt(t.ID, 10, 64); err == nil && e.pg() != nil {
		if err := e.pg().SetNeedsOperator(n, reason); err != nil {
			log.Printf("[engine] task %s failed to persist needs_operator: %v", t.ID, err)
			return
		}
	}
	if e.m != nil {
		if err := e.m.SetTaskStatus(t.ID, db.StatusNeedsOperator); err != nil {
			log.Printf("[engine] task %s failed to mirror needs_operator: %v", t.ID, err)
		}
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "OPERATOR ACTION REQUIRED: " + reason})
}

// notifyStagnation pushes one planner trigger per repeatedly-failing direction
// (the same signal graph_overview's stagnation_warning carries), so the next
// round is told to change approach instead of re-dispatching it. One trigger per
// direction per task.
func (e *Engine) notifyStagnation(t *Task) {
	e.closeStagnantDirections(t)
	for _, d := range agent.StagnationDirections(t.Store) {
		dir, _ := d["direction"].(string)
		repeats, _ := d["repeats"].(int)
		if dir == "" || repeats <= 0 {
			continue
		}
		if _, fired := e.stagFired.LoadOrStore(t.ID+"\x00"+dir, true); fired {
			continue
		}
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "stagnation", Detail: dir, Count: repeats})
		t.trigMu.Unlock()
		t.Notify()
	}
}

// stagnationCloseRepeats resolves stagnation_close_repeats (0 = off).
func (e *Engine) stagnationCloseRepeats() int {
	if pg := e.pg(); pg != nil {
		return pg.StagnationCloseRepeats()
	}
	return 0
}

// closeStagnantDirections enforces stagnation_close_repeats: a direction that
// already ended N intents with nothing produced is closed (stopped) instead of
// being dispatched again, and the planner is told why. Off at 0.
func (e *Engine) closeStagnantDirections(t *Task) {
	limit := e.stagnationCloseRepeats()
	if limit <= 0 {
		return
	}
	stagnant, err := t.Store.StagnantDirections(limit)
	if err != nil || len(stagnant) == 0 {
		return
	}
	intents, err := t.Store.ListByKind(db.KindIntent, 300)
	if err != nil {
		return
	}
	closedAny := false
	for _, in := range intents {
		if in.State != "open" {
			continue
		}
		summary := intentSummaryOf(in)
		key := db.DirectionKey(summary)
		repeats, ok := stagnant[key]
		if !ok {
			continue
		}
		reason := fmt.Sprintf("stagnation: %d attempts of this direction produced no new fact or finding (stagnation_close_repeats=%d)", repeats, limit)
		closed, err := t.Store.StopStagnantIntent(in.ID, reason)
		if err != nil || !closed {
			continue
		}
		closedAny = true
		uid := in.ID
		e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("intent #%d: open -> stopped (%s)", in.ID, reason)})
		// Explain the closure to the planner once per direction, in the same
		// shape as the repeated-direction trigger it already renders.
		if _, fired := e.stagFired.LoadOrStore(t.ID+"\x00stagnation:"+key, true); !fired {
			t.trigMu.Lock()
			t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "stagnation", Detail: summary, Count: repeats})
			t.trigMu.Unlock()
		}
	}
	if closedAny {
		t.Notify()
	}
}

// ParkIntentForOperator pauses one intent through the normal pause path so a
// timed-out operator hand-off stops costing a worker slot. The ask_operator
// timeout path calls it: a live worker is asked to pause (runIntent settles it as
// paused and derives its reflections), while an intent with no live worker is
// parked directly.
func (e *Engine) ParkIntentForOperator(taskID string, intentID int64) {
	if e.m == nil {
		return
	}
	t, ok := e.m.Task(taskID)
	if !ok || t == nil {
		return
	}
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run != nil {
		run.cancel(agent.AbortWorkPausedByUser)
		return
	}
	if err := e.pauseIntent(t, intentID); err != nil {
		log.Printf("[engine] task %s intent #%d failed to park for the operator: %v", taskID, intentID, err)
	}
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// The heartbeat timer is armed at loop entry, timing from task start: even for seed tasks that skip the first planner round
	// (Run does not kick the first round when frontier is non-empty) and block here, the heartbeat will still fire the first planning round at "task start + interval".
	// Afterwards, every wakeup (edge/heartbeat) re-arms the timer, so the interval measures the time since the last planning trigger of any kind.
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	// runRound runs one planning round (including debounce coalescing and each guard). src is only used to distinguish the trigger source in logs.
	runRound := func(src string) {
		if src != "heartbeat" {
			// debounce: coalesce a burst of changes into one planning round
			timer := time.NewTimer(e.debounce)
		drain:
			for {
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-t.notify:
				case <-timer.C:
					break drain
				}
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		// needs_operator is not terminal but is the same "do not plan" state: the
		// planner itself reported that the engagement cannot continue without a
		// human, so every further round would re-derive the same block.
		if status := t.lifecycleSnapshot().Status; isTerminalStatus(status) {
			e.stopTaskRuntime(t)
			return
		} else if status == db.StatusNeedsOperator {
			return
		}
		// A task-level timeout wind-down is in progress: ordinary wakeups are discarded, so neither the worker's wind-down write-back nor Resume's Notify will proceed anymore.
		// Trigger a regular planning round; the final round is driven directly by the coordinator (settleTask) and does not go through here.
		if e.isSettling(t.ID) {
			return
		}
		// Goalless (manual direct-dispatch) branch: when the task has no open goals left, the planner does not run, because running it would re-judge the task.
		// met→cancelExec kills the user's intent to deliver directly via the main agent. Whether to end is now decided by the frontier:
		// If open/running intents remain → keep running and wait silently; once all intents have been drained → transition to done.
		// The whole section is pure Go, triggers no LLM call, and does not emit a planning-round marker.
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers() // Discard accumulated done/finding triggers to avoid unbounded growth in long goalless sessions
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// Frontier is drained with no intents running → wrap up. Use the Guarded version for the CAS to avoid colliding with concurrent
				// state transitions for pause/delete/timeout wrap-up.
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s failed to persist done during wrap-up: %v", t.ID, err)
				} else if won {
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: goallessTaskDoneSummary})
				}
				e.stopTaskRuntime(t)
			}
			return // The goalless branch never enters planner.Plan
		}
		// quiet-mode (#79): an edge round is redundant while work is in flight
		// and the open-goal set is unchanged since the last completed round —
		// there is no new decision for the plan to make. Drain the triggers so
		// they do not accumulate and let the heartbeat supervise; the next edge
		// after a goal opens or closes, or once the frontier drains and all
		// workers are idle, plans for real.
		if src == "edge" && t.lifecycleSnapshot().PlanQuietMode && e.quietSkipEdge(t) {
			// Keep churn: its one-shot claim is already spent, so discarding it
			// here would lose the trigger for the rest of the task.
			t.discardTriggersExceptChurn()
			log.Printf("[planner] task %s quiet: work in flight, goals unchanged, edge round skipped", t.ID)
			return
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		if e.isSettling(t.ID) {
			return
		}
		if e.budgetBlocked(t) {
			return
		}
		e.stampFirstRun(t) // First real planning → stamp first_run_at + compute deadline (only for tasks with a timeout)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; with task deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		ectx = agent.WithToolQuery(ectx, t.Goal)
		if ledger := e.refreshBudget(t); ledger != nil {
			state := ledger.State()
			meter := ledger.StartPlannerRound(false)
			defer meter.Finish()
			ectx = agent.WithBudgetRound(ectx, agent.BudgetRound{Line: state.Line(), Meter: meter})
		}
		log.Printf("[planner] task %s planning… (triggered by %s)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf(plannerRoundSummaryFmt, e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		intentsBefore, _ := t.Store.CountIntents()
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		e.EndLLMCall(t.ID)
		if l := e.syncBudget(t); l != nil {
			l.SyncSpent(e.llmUsageTotal(t.ID))
		}
		t.wakeWorkers()
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s planning error: %v", t.ID, err)
		case met:
			log.Printf("[planner] task %s judged goal achieved: %s", t.ID, reason)
			e.finishGoalMet(t)
		default:
			log.Printf("[planner] task %s planning complete", t.ID)
		}
		e.checkZeroProgress(t, met, err, intentsBefore)
		// Record the post-round open-goal fingerprint for quiet-mode (#79):
		// goals opened or closed by this round change it, so a later edge can
		// tell "nothing changed" apart from "the plan input changed".
		if fp, err := t.Store.OpenGoalFingerprint(); err == nil {
			e.goalFP.Store(t.ID, fp)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker exit / finding / kill / resume / seed first round
		case <-heartbeat.C:
			// Periodic fallback: deadlock fallback + wake-up to supervise in-flight worker (steer/kill) + periodic recheck.
			// The idle watchdog supervises the case where the heartbeat round itself
			// keeps finding nothing to do: one forced round, then park the task.
			switch e.idleWatchdog(t) {
			case "park":
				e.parkTaskForOperator(t, idleWatchdogParkReason)
				return
			case "force":
				log.Printf("[planner] task %s idle watchdog: nothing in flight and no activity for %d heartbeats; forcing a planning round", t.ID, e.idleWatchdogLimit())
			}
			runRound("heartbeat")
		}
		// After each wake (edge or heartbeat), re-arm the heartbeat: any planning trigger recomputes this idle timer.
		resetPlannerTimer(heartbeat, interval)
	}
}

// finishGoalMet records the planner's met verdict through the same terminal guard
// as every other terminal writer, so a timeout or failure that already won is
// kept, then stops the workers still running: whatever their in-flight intent
// produces is no longer meaningful. The next worker loop iteration hits the
// terminal-state gate and no longer claims new intents; the cancelled batch falls
// through to the "task completed" branch and is classified as stopped.
func (e *Engine) finishGoalMet(t *Task) {
	if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
		log.Printf("[planner] task %s failed to persist completion mark: %v", t.ID, err)
	} else if !won {
		log.Printf("[planner] task %s already terminal at goal-met write, keeping the winning status", t.ID)
	}
	e.cancelExec(t.ID, agent.AbortGoalMet)
	e.stopTaskRuntime(t)
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		wakeCh := t.workWakeCh()
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if waitWakeOrTimer(ctx, wakeCh, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if waitWakeOrTimer(ctx, wakeCh, 2*time.Second) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if waitWakeOrTimer(ctx, wakeCh, 2*time.Second) {
				return
			}
			continue // Task is wrapping up after timeout: no longer claim new intents (running ones finish on their own; the coordinator waits for their drain).
		}
		if status := t.lifecycleSnapshot().Status; isTerminalStatus(status) {
			e.stopTaskRuntime(t)
			return
		} else if status == db.StatusNeedsOperator {
			if waitWakeOrTimer(ctx, wakeCh, 2*time.Second) {
				return
			}
			continue // Waiting on a human (needs_operator): stop claiming intents.
		}
		if e.budgetBlocked(t) {
			return
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			e.decInflight(t.ID)
			continue
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && waitWakeOrTimer(ctx, wakeCh, 5*time.Second) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent, token := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s claimed intent #%d", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, token, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
// token is the claim's fencing token: a heartbeat renews the claim while the worker
// is busy, and every intent state write below is fenced on it, so a worker whose
// claim was taken over cannot overwrite the new claimer.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, token int64, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // First real execution → stamp first_run_at and compute deadline (only for tasks with a timeout).
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; with task deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := retryIntentWrite(func() error {
			return t.Store.SettleIntentClaim(intent.ID, token, "open")
		}); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to roll back after claim: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	// Per-intent LLM rotation (#85): attach after execContextFor so a cached
	// per-task execCtx does not discard the per-intent profile pin.
	if t.LLMRotate {
		if head, ok := t.nextRotatedProfile(); ok {
			workCtx = withLLMProfilePin(workCtx, head)
		}
	}
	e.registerWork(intent.ID, workCancel)
	stopHeartbeat := startClaimHeartbeat(t.Store, db.IntentClaimHeartbeatInterval, name, intent.ID, token, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	workCtx = llmrec.WithIntentID(workCtx, iid)
	workCtx = agent.WithToolQuery(workCtx, intentToolQuery(t.Goal, intent))
	// Hierarchical budget (opt-in): meter this run against its intent/task
	// ceiling. The watcher polls the llm_usage ledger and cancels the run with a
	// named cause when either ceiling is reached.
	if ledger := e.syncBudget(t); ledger != nil {
		meter := ledger.StartIntent()
		workCtx = agent.WithIntentMeter(workCtx, meter)
		defer meter.Finish()
		stopWatch := e.startIntentBudgetWatch(workCtx, t.ID, ledger, meter, workCancel)
		defer stopWatch()
	}
	// nudges are intentionally built outside the model_error rerun loop: the cap on idle-spin continuation is the total for "this intent";
	// a rerun round should not reset the budget to zero and start over.
	var hooks harness.HookRunner = steerHooks{
		inner:  t.Guard.Hooks(),
		drain:  func() (string, bool) { return e.drainSteer(iid) },
		nudges: &atomic.Int64{},
		limit:  e.emptyTurnNudgeLimit(),
		label:  label,
	}
	hooks = agent.WrapWorkerBudgetHooks(hooks, agent.IntentMeterFrom(workCtx))
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	runOnce := func() (agent.IntentOutcome, error) {
		e.BeginLLMCall(t.ID)
		defer e.EndLLMCall(t.ID)
		if hasChatMessage {
			return worker.ExecuteWithMessageOutcome(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		}
		return worker.ExecuteOutcome(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	outcome, err := runOnce()
	reason := harness.TerminalReason(outcome.TerminalReason)
	wrote := outcome.Writes
	deltaSummary := outcome.DeltaSummary
	// model_error ends → rerun a few more times (retry after backoff). Only while the intent still belongs to this work and the task
	// Retry only when not paused/terminated/cancelled [and not yet in the wrap-up phase]; otherwise yield to the corresponding branch handling (during wrap-up, do not
	// Retry again, so that backoff does not crowd out the graceful-shutdown window of other worker).
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s intent #%d ended with model_error, retrying after %v (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // Cancelled during backoff (terminated/paused) → hand off to the branch below
		}
		outcome, err = runOnce()
		reason = harness.TerminalReason(outcome.TerminalReason)
		wrote.Facts += outcome.Writes.Facts
		wrote.Assets += outcome.Writes.Assets
		wrote.Findings += outcome.Writes.Findings
		if outcome.DeltaSummary != "" {
			deltaSummary = outcome.DeltaSummary
		}
	}
	stopHeartbeat() // no longer busy: the state writes below follow within the just-renewed claim
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled by kill_work while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	// The intent or task budget ceiling cancelled this run. Settle it as
	// exhausted (kept write-back survives) and, for the task ceiling, end the
	// task as a normal budget stop.
	if errors.Is(workCause, agent.AbortIntentBudgetExhausted) || errors.Is(workCause, agent.AbortTaskBudgetExhausted) {
		controlErr = e.settleIntent(t, intent.ID, token, "running", "exhausted")
		if controlErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist budget stop: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s intent #%d ended by budget (%v), wrote back %s", name, t.ID, intent.ID, workCause, wrote)
		e.notifyStagnation(t)
		e.deriveIntentReflections(t.ID, intent.ID)
		if errors.Is(workCause, agent.AbortTaskBudgetExhausted) && !isTerminalStatus(t.lifecycleSnapshot().Status) {
			e.finishTaskBudgetExhausted(t)
		}
		t.NotifyOutcome(intent.ID, agent.IntentOutcome{State: "exhausted", BlockerCode: "budget_exhausted"})
		return true
	}
	if action == "pause" {
		controlErr = e.settleIntent(t, intent.ID, token, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist paused state: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		e.announceIntentPause(t, intent.ID)
		log.Printf("[worker %s] task %s intent #%d paused", name, t.ID, intent.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = e.settleIntent(t, intent.ID, token, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist cancel fence: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s intent #%d stopped, waiting for cancel cleanup", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// The heartbeat was rejected: the claim expired and another worker took the
	// intent over. This run's result is void and the intent state is not ours to
	// write (the fence would reject every write below).
	if errors.Is(workCause, agent.AbortWorkClaimLost) {
		log.Printf("[worker %s] task %s intent #%d claim lost to another worker, result discarded", name, t.ID, intent.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := retryIntentWrite(func() error {
			return t.Store.SettleIntentClaim(intent.ID, token, "open")
		}); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to roll back task pause: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// The hard-fallback cancel of task-timeout wrap-up (neither pause nor kill) cancelled this run → classify as exhausted (already wrapped up),
	// Do not mistakenly mark it as blocked. At this point the worker has usually already written the result back during the settlement phase.
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := e.settleIntent(t, intent.ID, token, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist timeout wrap-up state: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d ended by timeout wrap-up (exhausted), wrote back %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// Task was already judged complete (done via the normal path) → the cancelExec above canceled this run. The intent result is now meaningless,
	// mark it stopped (not blocked), so the intent state of the completed task is not polluted.
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := e.settleIntent(t, intent.ID, token, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist terminal stop: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d cancelled because the task completed (stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	// A killed intent still ends a batch, so its reflections are derived here too.
	if killed {
		if err := e.settleIntent(t, intent.ID, token, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s intent #%d failed to persist planner stop: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s intent #%d terminated (stopped)", name, t.ID, intent.ID)
		e.notifyStagnation(t)
		e.deriveIntentReflections(t.ID, intent.ID)
		e.touch(t.ID)
		t.NotifyOutcome(intent.ID, agent.IntentOutcome{State: "stopped"})
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// Terminal branching: hitting the step limit ≠ completion. max_turns → exhausted (so the planner knows this direction
	// tried but not truly completed, needs a different angle, rather than being treated as already covered and permanently skipped); error/hook-stop → blocked; normal → done.
	state := "done"
	blockerCode := ""
	switch {
	case err != nil:
		state = "blocked"
		blockerCode = string(reason)
		if blockerCode == "" {
			blockerCode = "error"
		}
	case reason == harness.ReasonStopHookPrevented || reason == harness.ReasonHookStopped ||
		reason == harness.ReasonBlockingLimit || reason == harness.ReasonPromptTooLong || reason == harness.ReasonImageError:
		state = "blocked"
		blockerCode = string(reason)
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		log.Printf("[worker %s] intent %d hit the step limit (exhausted), wrote back %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		log.Printf("[worker %s] intent %d run timed out (exhausted), wrote back %s after wrap-up", name, intent.ID, wrote)
	}
	var stateErr error
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		reasonCode := db.IntentBlockedLLMQuota
		if errors.Is(err, errProviderRefused) {
			reasonCode = db.IntentBlockedLLMRefused
		}
		blockerCode = reasonCode
		stateErr = retryIntentWrite(func() error {
			return t.Store.SettleIntentClaimBlocked(intent.ID, token, reasonCode)
		})
	} else {
		stateErr = e.settleIntent(t, intent.ID, token, "running", state)
	}
	if stateErr != nil {
		log.Printf("[worker %s] task %s intent #%d failed to persist terminal state %s: %v", name, t.ID, intent.ID, state, stateErr)
		if errors.Is(stateErr, db.ErrIntentClaimLost) {
			return true // taken over: the intent is not finished, its new claimer reports the result
		}
	}
	log.Printf("[worker %s] task %s intent #%d ended: %s (wrote back %s)", name, t.ID, intent.ID, state, wrote)
	if state == "exhausted" {
		e.notifyChurn(t, intent.ID)
	}
	// Stagnation is the direction-level counterpart of churn: push it as a trigger
	// like churn so the next round is told to change approach.
	e.notifyStagnation(t)
	// End-of-batch reflections, before the planner is woken so the next round
	// already sees them. Bounded and log-only: never changes the outcome.
	e.deriveIntentReflections(t.ID, intent.ID)
	e.touch(t.ID)
	t.NotifyOutcome(intent.ID, agent.IntentOutcome{
		State:          state,
		TerminalReason: string(reason),
		Writes:         wrote,
		BlockerCode:    blockerCode,
		DeltaSummary:   deltaSummary,
	}) // results changed the graph -> wake the planner (with structured intent outcome)
	return true
}

// pauseIntent parks a running intent as paused, then finishes it the way a
// terminal intent ends: derive its reflections and wake the planner. A pause is
// a live signal (a human question is pending, see ask_operator), so the planner
// must see it now instead of at the next heartbeat - otherwise the following
// round reads a drained frontier and dispatches fresh work against the very
// block it is waiting on.
func (e *Engine) pauseIntent(t *Task, intentID int64) error {
	if err := e.setIntentState(t, intentID, "running", "paused"); err != nil {
		return err
	}
	e.announceIntentPause(t, intentID)
	return nil
}

// announceIntentPause is the shared tail of a paused settle: reflections, a
// last-activity touch, and the planner wake that must see the pause immediately.
func (e *Engine) announceIntentPause(t *Task, intentID int64) {
	e.deriveIntentReflections(t.ID, intentID)
	e.touch(t.ID)
	t.NotifyOutcome(intentID, agent.IntentOutcome{State: "paused"}) // the graph changed -> wake the planner (with the just-paused intent id)
}

// deriveIntentReflections records the deterministic end-of-batch reflections of
// one intent after its terminal state is persisted. Best-effort by design: it
// runs on a bounded context, logs only, and can never change the intent
// outcome or hold up shutdown for more than that budget.
func (e *Engine) deriveIntentReflections(taskID string, intentID int64) {
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := e.m.PG().DeriveIntentReflections(ctx, tid, intentID); err != nil {
		log.Printf("[memory] intent reflection derivation failed for task %s intent #%d: %v", taskID, intentID, err)
	}
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return errors.New(errDetachedWorkerNotReady)
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	detachedToken, err := t.Store.ClaimPausedIntentToken(intentID)
	if err != nil {
		return err
	}
	if detachedToken == 0 {
		// Resume CAS conflict: its meaning is the same as the resume path in controlIntent and sendWorkerMessage,
		// so it reuses errIntentCtrlStateConflictFmt from task_control.go to keep a single source of truth.
		return fmt.Errorf(errIntentCtrlStateConflictFmt, db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	intentCtx := llmrec.WithIntentID(ctx, intentID)
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(intentCtx, t, "chat", worker, node, detachedToken, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"blocked_on_operator", "queued_for_admission", "llm_unavailable_queued", "task_deleted",
		// A graceful shutdown cancels every run with this cause. Treating it as a
		// pause returns the intent to the frontier, which is what AbortShutdown
		// promises ("leftover running intents are reset to open and re-executed
		// after restart"). Without it the run falls through to the default
		// classifier and is written as "blocked", which Frontier never selects,
		// so every restart would silently discard the work in flight.
		"shutdown":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-timer.C:
		return false
	}
}

func waitWakeOrTimer(ctx context.Context, wake <-chan struct{}, d time.Duration) (done bool) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-wake:
		return false
	case <-timer.C:
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) (*db.Node, int64) {
	fr, _ := t.Store.Frontier(20)
	for _, in := range fr {
		if token, err := t.Store.ClaimIntentToken(in.ID, name); err == nil && token != 0 {
			return in, token
		}
	}
	return nil, 0
}

// settleIntent persists a claim-fenced intent state write and announces it on
// the task's activity stream. The fence makes a worker whose claim was taken
// over write nothing (it gets db.ErrIntentClaimLost instead).
func (e *Engine) settleIntent(t *Task, intentID, token int64, expected, state string) error {
	if err := retryIntentWrite(func() error {
		return t.Store.SettleIntentClaim(intentID, token, state)
	}); err != nil {
		return err
	}
	id := intentID
	e.emitActivity(t, db.Activity{NodeID: &id, Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("intent #%d: %s -> %s", intentID, expected, state)})
	return nil
}

// startClaimHeartbeat renews an intent claim every interval while its worker is
// busy. A heartbeat rejected with db.ErrIntentClaimLost means the claim expired
// and another worker took the intent over: the run is cancelled with
// AbortWorkClaimLost so the stale worker stops and writes nothing. Any other
// store error is logged and retried on the next tick; the claim survives until
// db.IntentClaimTTL passes without a heartbeat. stop blocks until it has ended.
func startClaimHeartbeat(store *db.ExplorationStore, interval time.Duration, label string, intentID, token int64, cancel context.CancelCauseFunc) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
			}
			err := store.HeartbeatIntentClaim(intentID, token)
			if errors.Is(err, db.ErrIntentClaimLost) {
				log.Printf("[worker %s] intent #%d heartbeat rejected, cancelling this run: %v", label, intentID, err)
				cancel(agent.AbortWorkClaimLost)
				return
			}
			if err != nil {
				log.Printf("[worker %s] intent #%d heartbeat failed, retrying: %v", label, intentID, err)
			}
		}
	}()
	return func() { close(quit); <-done }
}

// claimSweepLoop periodically returns this task's expired intent claims (no
// heartbeat within db.IntentClaimTTL: the claiming worker crashed or its process
// is gone) to the frontier, where the worker loops re-claim them. The startup
// reset alone would miss a claim that was still live when this process started.
func (e *Engine) claimSweepLoop(ctx context.Context, t *Task) {
	ticker := time.NewTicker(db.IntentClaimHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		n, err := t.Store.ResetRunningIntents()
		e.decInflight(t.ID)
		if err != nil {
			log.Printf("[engine] task %s expired-claim sweep failed: %v", t.ID, err)
		} else if n > 0 {
			log.Printf("[engine] task %s returned %d expired intent claims to open", t.ID, n)
		}
	}
}
