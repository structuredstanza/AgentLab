package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// Task-level timeout coordinator (see docs/\u4efb\u52a1\u7ea7\u8d85\u65f6\u4e0e\u6536\u5c3e\u8bbe\u8ba1.md §4/§8.5).
// Absolute wall clock: one timer goroutine per task that has a timeout; when it fires, it drives the ordered wind-down sequence:
//   ① settling → ② worker stops taking new intents / ③ planner discards ordinary notify
//   ④ wait for running worker drain (subject to grace) → ⑤ one final planner judgment round → ⑥ set terminal state (with guard)

const (
	settleDrainGrace     = 90 * time.Second // Upper limit for waiting on the worker to finish a graceful shutdown; if exceeded, hard cancel
	deadlinePollInterval = 2 * time.Second  // Polling interval while the deadline is not yet stamped or the LLM is not ready
	deadlineMaxSleep     = 30 * time.Second // Maximum single sleep duration (so the terminal state is periodically re-checked)
)

// ---------- settling state ----------

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

// markSettling flips settling on; returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- In-flight count (worker.Execute + planner.Plan), used for drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix) from the lifecycle
// snapshot, the only place resume credits the paused interval onto. 0 = no
// timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	return t.lifecycleSnapshot().DeadlineAt
}

// deadlineFrozen reports whether the task's timeout clock is stopped: a user
// pause, an engine pause, or a block waiting for the operator. Resume credits the
// paused interval onto deadline_at, so a frozen task must never be timed out.
func (e *Engine) deadlineFrozen(t *Task) bool {
	state := t.lifecycleSnapshot()
	return state.Paused || e.IsPaused(t.ID) || state.Status == db.StatusNeedsOperator
}

// abandonSettle drops a wind-down whose clock froze mid-sequence, so a paused or
// blocked task neither runs the final planner round nor gets its status
// overwritten. Clearing settling lets a later resume run normally.
func (e *Engine) abandonSettle(t *Task) bool {
	if !e.deadlineFrozen(t) {
		return false
	}
	e.settling.Delete(t.ID)
	log.Printf("[deadline] task %s is paused or waiting for the operator, abandoning the wrap-up", t.ID)
	return true
}

// resetTimeoutRevival clears only the per-run timeout state after PostgreSQL has
// atomically committed timeout -> running and reset first_run_at/deadline_at. The
// configured TimeoutSeconds remains on Task, so the next real Planner/Worker run
// stamps a fresh full budget. coordStarted is reset because the coordinator that
// produced the timeout has already completed (or is in its final return path).
func (e *Engine) resetTimeoutRevival(taskID string) {
	e.settling.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s failed to stamp first_run: %v", t.ID, err)
		e.stamped.Delete(t.ID) // Allow the next retry
		return
	}
	if dl > 0 {
		log.Printf("[deadline] task %s first run, deadline at %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

// ---------- Coordinator ----------

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.TimeoutSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	// The final planning round runs through the same tools as any other round, so
	// its context carries the task's session like the loops' does.
	runTaskRoutine(rt, func(loopCtx context.Context) { e.deadlineCoordinator(taskSessionContext(loopCtx, e.m, t.ID), t) })
}

// deadlineCoordinator waits until the task's absolute deadline, then runs the settle
// sequence. The deadline is re-read from the lifecycle snapshot every tick (resume
// credits the paused interval onto it) and the clock is stopped while the task is
// paused or waiting for the operator.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		state := t.lifecycleSnapshot()
		if isTerminalStatus(state.Status) {
			e.stopTaskRuntime(t)
			return // already finished (goals met / failed) — nothing to time out
		}
		if e.deadlineFrozen(t) {
			if sleepCtx(ctx, deadlinePollInterval) {
				return
			}
			continue
		}
		dl := state.DeadlineAt
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			nap := remaining
			if nap > deadlineMaxSleep {
				nap = deadlineMaxSleep
			}
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		e.settleTask(ctx, t)
		return
	}
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task) {
	if !e.markSettling(t.ID) {
		return
	}
	log.Printf("[deadline] task %s reached the timeout limit, entering wrap-up sequence", t.ID)

	// ④ Wait for the worker/planner drain (a running run finishes its wrap-up on its own, bounded by its MaxDuration).
	// Still not drained after the grace period → hard cancel this task's exec ctx (the settling-aware branch classifies it correctly).
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain timed out (%s), hard-cancelling running work", t.ID, settleDrainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // Give the worker branch a moment to persist/classify
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // Engine-wide shutdown
		}
	}

	// The operator may have paused or blocked the task while it drained: the clock
	// is frozen then, so abandon the wind-down instead of overwriting the state the
	// human asked for.
	if e.abandonSettle(t) {
		return
	}

	// ⑤ Final round of the planner (task-timeout wording, final goal judgment, does not produce new intents).
	met := e.runFinalPlannerRound(ctx, t)
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)
	if e.abandonSettle(t) {
		return
	}

	// ⑥ Set the final state (with guard): met → done (completed); otherwise, timeout. If the regular path has already set done,
	// the guard (SetTaskStatusGuarded) rejects overwriting, preserving the completed semantics.
	status := "timeout"
	if met {
		status = "done"
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, status)
	switch {
	case err != nil:
		log.Printf("[deadline] task %s failed to set terminal status: %v", t.ID, err)
	case won:
		log.Printf("[deadline] task %s wrap-up complete, terminal status=%s", t.ID, status)
		e.stopTaskRuntime(t)
	default:
		log.Printf("[deadline] task %s was already in a terminal status during wrap-up, keeping original status", t.ID)
		e.stopTaskRuntime(t)
	}
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
// timeoutFinalRoundSummaryFmt is a display-only activity summary of the last planning round when the task times out,
// with no node_id, exposed only to the transcript, and not touching the feedback path. [[G132]]
const timeoutFinalRoundSummaryFmt = "Task timeout wrap-up and final verdict (round %d)"

func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	for planner == nil {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) || e.deadlineFrozen(t) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	// Independent ctx (not attached to execCancel, so pause/hard cancel does not interrupt this final round), with Final injecting the task timeout word.
	fctx := e.clockCtx(ctx, t, true)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf(timeoutFinalRoundSummaryFmt, e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	met, reason, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s final planning round error: %v", t.ID, err)
	} else if met {
		log.Printf("[deadline] task %s final verdict: goal achieved: %s", t.ID, reason)
	}
	return met
}
