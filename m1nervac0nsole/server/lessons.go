package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// rsiLessonsMode reads the shadow-mode switch:
//
//	off (default)  no selection, no logging, no prompt change
//	shadow         select lessons and log what would have been shown
//	inject         select, log, and append the block to planner/worker prompts
//
// The flag is read per task-bundle build, so changing it needs a new task or a
// task-agent invalidation, not a restart.
func rsiLessonsMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("M1NERVAC0NSOLE_RSI_LESSONS"))) {
	case "shadow":
		return "shadow"
	case "inject":
		return "inject"
	default:
		return "off"
	}
}

// wireTaskLessons selects the lessons visible to a task and, in inject mode,
// attaches the rendered block to the planner and worker. The block is
// code-owned: it is appended after the rendered prompt and cannot be removed
// by editing the prompt in the UI. Usage is logged in both modes so a later
// comparison can tell which tasks saw which lessons.
//
// The operational-memory block (server/memory.go) rides this same wiring and
// the same SetLessonsBlock call, so the prompt has one code-owned tail instead
// of two competing ones. The memory store is bound first and unconditionally;
// the per-round memory provider and the start-of-task block follow the
// injection switch.
func (s *Server) wireTaskLessons(t *Task, wk *agent.Worker, pl *agent.Planner) {
	if t == nil {
		return
	}
	// The noise-profile guidance is operator policy, not task-derived data, so it
	// rides the worker's code-owned prompt tail and is set regardless of the
	// lesson and memory injection modes.
	wk.SetNoiseBlock(agent.NoiseProfileBlock(storedNoiseProfile(s.m.PG()).Name))
	memMode := memoryMode()
	s.bindTaskMemory(t, wk, pl, memMode)
	lessonMode := rsiLessonsMode()
	if lessonMode == "off" && memMode == "off" {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	var injected []string
	if lessonMode != "off" {
		// Bounded and rooted at the server: this runs on agent construction,
		// which holds the task's admission.
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		lessons, err := s.m.PG().TaskLessonsAdopted(ctx, taskID, 8)
		if err != nil {
			log.Printf("[rsi] lesson selection failed for task %s: %v", t.ID, err)
		} else {
			if block := db.RenderLessons(lessons, 1800); block != "" && lessonMode == "inject" {
				injected = append(injected, block)
			}
			ids := make([]int64, 0, len(lessons))
			for _, l := range lessons {
				ids = append(ids, l.ID)
			}
			if err := s.m.PG().LogLessonUsage(ctx, taskID, ids, lessonMode); err != nil {
				log.Printf("[rsi] lesson usage log failed for task %s: %v", t.ID, err)
			}
		}
	}
	if memMode != "off" {
		if block := s.taskMemoryBlock(t, taskID, memMode); block != "" && memMode == "inject" {
			injected = append(injected, block)
		}
	}
	if len(injected) == 0 {
		return
	}
	combined := strings.Join(injected, "\n\n")
	wk.SetLessonsBlock(combined)
	pl.SetLessonsBlock(combined)
}

// taskLessons returns the lessons visible to one task plus the rendered block.
// Read-only: it never extracts.
func (s *Server) taskLessons(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	lessons, err := s.m.PG().TaskLessons(r.Context(), id, 50)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		log.Printf("[rsi] lesson list failed for task %d: %v", id, err)
		writeErr(w, 500, "lesson query failed")
		return
	}
	writeJSON(w, 200, map[string]any{
		"mode":    rsiLessonsMode(),
		"lessons": lessons,
		"block":   db.RenderLessons(lessons, 1800),
		"count":   len(lessons),
	})
}

// extractTaskLessons derives candidate lessons from one task's findings and
// retests. It is idempotent; call it after the task closes (the manager does
// this automatically on terminal status) or manually for a backfill.
func (s *Server) extractTaskLessons(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	n, err := s.m.PG().ExtractLessonsForTask(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		log.Printf("[rsi] lesson extraction failed for task %d: %v", id, err)
		writeErr(w, 500, "lesson extraction failed")
		return
	}
	writeJSON(w, 200, map[string]any{"extracted": n})
}

// patchLesson serves PATCH /api/lessons/{id}: an owner moves one lesson through
// candidate -> adopted/retired. Extraction only ever writes candidates, and the
// prompt injection path reads adopted lessons only, so this is the gate that
// lets a lesson reach an agent.
func (s *Server) patchLesson(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid lesson id")
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	status := strings.TrimSpace(body.Status)
	if status != "candidate" && status != "adopted" && status != "retired" {
		writeErr(w, 400, "status must be candidate, adopted or retired")
		return
	}
	lesson, err := s.m.PG().SetLessonStatus(r.Context(), id, status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "lesson not found")
	case errors.Is(err, db.ErrMemoryInvalid):
		writeErr(w, 400, err.Error())
	case err != nil:
		log.Printf("[rsi] lesson %d patch failed: %v", id, err)
		writeErr(w, 500, "lesson update failed")
	default:
		writeJSON(w, 200, map[string]any{"lesson": lesson})
	}
}
