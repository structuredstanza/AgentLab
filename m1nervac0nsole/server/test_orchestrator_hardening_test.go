package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
)

func TestTaskExecutionPausedIncludesBlockedOnOperator(t *testing.T) {
	if !taskExecutionPaused(agent.AbortBlockedOnOperator) {
		t.Fatal("blocked_on_operator must return running intents to frontier(open)")
	}
}

func TestSteerWorkAndDetachWorkNoOrphan(t *testing.T) {
	e := NewEngine(nil)
	for i := 0; i < 100; i++ {
		id := int64(1000 + i)
		_, cancel := context.WithCancelCause(context.Background())
		e.registerWork(id, cancel)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = e.SteerWork(id, "adjust course")
		}()
		go func() {
			defer wg.Done()
			_, complete := e.detachWork(id)
			complete(nil)
		}()
		wg.Wait()
		if _, ok := e.drainSteer(id); ok {
			t.Fatalf("iteration %d left orphaned steering message in steerBox", i)
		}
	}
}

func TestNextPlannerRoundAtomicConcurrency(t *testing.T) {
	e := NewEngine(nil)
	const workers = 16
	const iters = 25
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				e.nextPlannerRound("task-atomic")
			}
		}()
	}
	wg.Wait()
	if got := e.nextPlannerRound("task-atomic"); got != workers*iters+1 {
		t.Fatalf("nextPlannerRound=%d, want %d", got, workers*iters+1)
	}
}

func TestStopTaskRuntimeCancelsAndRetiresForStopTask(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "77", Status: "done", notify: make(chan struct{}, 1)}
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(context.Background(), task.ID, 1)
	e.started.Store(task.ID, true)
	e.coordStarted.Store(task.ID, true)
	e.deleteMu.RUnlock()

	exited := make(chan struct{})
	runTaskRoutine(rt, func(ctx context.Context) {
		<-ctx.Done()
		close(exited)
	})

	e.stopTaskRuntime(task)
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("stopTaskRuntime did not cancel terminal task runtime")
	}
	if e.Started(task.ID) {
		t.Fatal("stopTaskRuntime left started flag set")
	}
	if _, ok := e.coordStarted.Load(task.ID); ok {
		t.Fatal("stopTaskRuntime left coordStarted flag set")
	}
	e.StopTask(task.ID)
	e.runtimeMu.Lock()
	_, hasRetired := e.retiredRuntimes[task.ID]
	e.runtimeMu.Unlock()
	if hasRetired {
		t.Fatal("StopTask left retired runtime behind")
	}
}

func TestTaskWakeSignalBroadcastWakesAllWaiters(t *testing.T) {
	task := &Task{ID: "88", notify: make(chan struct{}, 1)}
	const n = 4
	chans := make([]<-chan struct{}, n)
	for i := 0; i < n; i++ {
		chans[i] = task.workWakeCh()
	}
	task.Notify()
	for i, ch := range chans {
		select {
		case <-ch:
		default:
			t.Fatalf("waiter %d was not woken by Task.Notify", i)
		}
	}
}

func TestTaskPlanTodosPersistsAcrossCalls(t *testing.T) {
	task := &Task{ID: "99"}
	s1 := task.PlanTodos()
	s2 := task.PlanTodos()
	if s1 == nil || s1 != s2 {
		t.Fatalf("PlanTodos did not return stable store: %p vs %p", s1, s2)
	}
}

func TestPlanQuietModeLifecycleSnapshot(t *testing.T) {
	task := &Task{ID: "100", PlanQuietMode: true}
	if !task.lifecycleSnapshot().PlanQuietMode {
		t.Fatal("lifecycleSnapshot did not mirror initial PlanQuietMode")
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.PlanQuietMode = false
	})
	if task.lifecycleSnapshot().PlanQuietMode {
		t.Fatal("lifecycleSnapshot did not reflect updated PlanQuietMode")
	}
}
