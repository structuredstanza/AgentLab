package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	actool "github.com/structuredstanza/norma/tool"
)

const askOperatorMaxImage = 10 << 20

// askOperatorWait bounds how long the tool blocks for the operator. The ask
// stays open past it, so a long human delay never loses the question; the
// default is short enough that a worker turn is not parked on a human for the
// whole run budget.
const (
	askOperatorWaitDefault = 120 * time.Second
	askOperatorWaitMax     = 600 * time.Second
)

var askOperatorImageExt = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true}

// toolAskOperator lets a worker formally request operator input. It waits for
// the answer instead of pausing the run: the operator replies through the
// existing intent-message path (which still pauses and resumes when the UI
// needs to), and a wait that times out leaves the ask open so the question is
// never lost.
func (s *Server) toolAskOperator() actool.CoreTool {
	return wrTool("ask_operator",
		"Ask for an operator decision, clarification, or existing authorized evidence that is not available to this task. The question appears in the intent's chat, optionally with a screenshot, and waits up to timeout_seconds. The result is {\"answered\":true,\"ask_id\":\"...\",\"answer\":\"...\"} or {\"pending\":true,\"ask_id\":\"...\"}. A retry of the same open question collects a late answer without creating a second ask. For a policy or environmental block, report the blocker; do not retry around it or ask the operator to run an equivalent action elsewhere.",
		map[string]any{"type": "object", "properties": map[string]any{
			"question":        map[string]any{"type": "string", "description": "State the blocker and the precise decision, clarification, or existing authorized evidence you need. Do not request credentials or an out-of-band workaround."},
			"image_path":      map[string]any{"type": "string", "description": "Optional path to a screenshot (png/jpg/jpeg/webp/gif, max 10MB)."},
			"timeout_seconds": map[string]any{"type": "integer", "description": "How long to wait for the operator, 1-600 seconds (default 120). The ask stays open after a timeout."},
		}, "required": []any{"question"}},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Question       string `json:"question"`
				ImagePath      string `json:"image_path"`
				TimeoutSeconds int    `json:"timeout_seconds"`
			}
			_ = json.Unmarshal(in, &req)
			q := strings.TrimSpace(req.Question)
			q = s.redactProviderCredentials(q)
			if q == "" {
				return actool.Errorf("Error: question is required"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID == 0 || ri.IntentID == 0 {
				return actool.Errorf("Error: ask_operator can only be used inside a worker intent run"), nil
			}
			taskID := fmt.Sprintf("%d", ri.TaskID)
			t := s.m.ResolveTask(taskID)
			if t == nil {
				return actool.Errorf("Error: task not found"), nil
			}
			q = askOperatorScopeNote(t.Goal, q)
			// A late answer for exactly this question is the operator's reply to
			// a previous attempt: hand it over before asking again.
			if askID, answer, ok := s.asks.takeLate(taskID, ri.IntentID, q); ok {
				return actool.Text(askOperatorAnswer(askID, answer)), nil
			}
			ask, created := s.asks.join(taskID, ri.IntentID, q)
			if created {
				att, err := stageAskOperatorImage(s.m.dir, taskID, req.ImagePath)
				if err != nil {
					s.asks.drop(taskID, ask)
					return actool.Errorf("Error: " + err.Error()), nil
				}
				text, att := handoffText(q, att, s.hasProviderCredentials())
				act := userActivityWithAttachments("worker", text, att)
				node := ri.IntentID
				act.NodeID = &node
				s.engine.emitActivity(t, act)
			}
			timeout := askOperatorWaitDefault
			if req.TimeoutSeconds > 0 {
				timeout = time.Duration(req.TimeoutSeconds) * time.Second
				if timeout > askOperatorWaitMax {
					timeout = askOperatorWaitMax
				}
			}
			wctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			if answer, ok := s.asks.wait(wctx, ask); ok {
				return actool.Text(askOperatorAnswer(ask.id, answer)), nil
			}
			// Still unanswered: free the worker slot. The intent parks as paused
			// (waiting on the operator) instead of the model deciding what to do.
			// A task being stopped is not a timeout and must not park anything.
			if ctx.Err() == nil && s.engine != nil {
				s.engine.ParkIntentForOperator(taskID, ri.IntentID)
			}
			return actool.Text(askOperatorPending(ask.id)), nil
		})
}

// askOperatorAnswer and askOperatorPending give the agent a stable result shape
// to branch on: answered carries the text, pending says the ask is still open.
func askOperatorAnswer(askID, answer string) string {
	b, _ := json.Marshal(map[string]any{"answered": true, "ask_id": askID, "answer": answer})
	return string(b)
}

func askOperatorPending(askID string) string {
	b, _ := json.Marshal(map[string]any{"pending": true, "ask_id": askID})
	return string(b)
}

// toolReportBlocked lets the planner stop an engagement that cannot continue
// without a human and name the exact action that would unblock it. It exists so
// the planner has a correct move other than dispatching yet another intent
// against a target that is absent, filtered, or missing a credential.
func (s *Server) toolReportBlocked() actool.CoreTool {
	return wrTool("report_blocked",
		"Stop this task because the engagement cannot continue without a human: the target is unreachable (host down, port filtered at the network layer, the address moved and the new one is unknown), a credential or tool is missing, or the network path is blocked in a way this runtime cannot fix. Do not dispatch another intent that would only re-check availability. The task moves to needs_operator with your reason, its planner and workers stop, and the operator sees the exact action they must take; resuming the task lets planning continue.",
		objSchema(map[string]any{
			"reason":          strParam("Why the engagement cannot continue, concretely: what was tried, what came back, and why no intent can advance it."),
			"operator_action": strParam("The decision, clarification, or existing authorized evidence needed before resuming. Do not request commands or other workarounds for the block."),
			"unblock_probe": map[string]any{
				"type":        "object",
				"description": "Optional: a TCP listener whose coming up means the block is gone (auto_resume_probe must be on). Validated against this task's authorized scope before it is stored; an out-of-scope destination is refused.",
				"properties": map[string]any{
					"kind": strParam("Probe kind; only \"tcp\" is accepted."),
					"host": strParam("Hostname or IP address to dial."),
					"port": map[string]any{"type": "integer", "description": "TCP port (1-65535)."},
				},
				"required": []string{"kind", "host", "port"},
			},
		}, "reason", "operator_action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Reason         string `json:"reason"`
				OperatorAction string `json:"operator_action"`
				UnblockProbe   *struct {
					Kind string `json:"kind"`
					Host string `json:"host"`
					Port int    `json:"port"`
				} `json:"unblock_probe"`
			}
			_ = json.Unmarshal(in, &a)
			reason := s.redactProviderCredentials(strings.TrimSpace(a.Reason))
			action := s.redactProviderCredentials(strings.TrimSpace(a.OperatorAction))
			if reason == "" || action == "" {
				return actool.Errorf("Error: reason and operator_action are both required"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID == 0 {
				return actool.Errorf("Error: report_blocked can only be used inside a task run"), nil
			}
			taskID := fmt.Sprintf("%d", ri.TaskID)
			t := s.m.ResolveTask(taskID)
			if t == nil {
				return actool.Errorf("Error: task not found"), nil
			}
			n, err := strconv.ParseInt(taskID, 10, 64)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			// An unusable or out-of-scope probe is refused before the task is
			// parked, so a bad condition never leaves the task blocked on a
			// probe the policy would never let the engine dial.
			var probe *db.UnblockProbe
			if a.UnblockProbe != nil {
				p, ok := validUnblockProbe(a.UnblockProbe.Kind, a.UnblockProbe.Host, a.UnblockProbe.Port)
				if !ok {
					return actool.Errorf("Error: unblock_probe must be {kind:\"tcp\", host, port 1-65535}"), nil
				}
				if _, dec := s.unblockProbeAddrs(ctx, ri.TaskID, p); !dec.Allow {
					return actool.Errorf("Error: unblock_probe refused by the task's authorized scope: " + dec.Reason), nil
				}
				probe = &p
			}
			// Stop the loops exactly like a task pause, BEFORE the block is
			// persisted: needs_operator is not terminal, so a crash between the
			// two writes must leave an ordinary paused task (resumable) rather
			// than a blocked status the resume path would refuse.
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortBlockedOnOperator); err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			// The status line shows only blocked_reason, so it must carry the action that resumes the task.
			if err := s.m.PG().SetNeedsOperatorProbe(n, reason+" | Operator action: "+action, probe); err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			// The reason lives in PostgreSQL; the live handle carries status only,
			// so mirror the status here for the loops' needs_operator gate.
			if err := s.m.SetTaskStatus(taskID, db.StatusNeedsOperator); err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			// Same activity shape ask_operator uses for its question: a user-kind
			// row so the operator sees the handoff in the task feed.
			s.engine.emitActivity(t, userActivityWithAttachments("planner",
				"OPERATOR ACTION REQUIRED: "+reason+" (do this: "+action+")", nil))
			return actool.Text("Block reported: this task is now needs_operator and this run is stopping. Do not dispatch further intents; the operator must act before planning resumes."), nil
		})
}

// hasProviderCredentials fails closed for screenshots: images cannot be reliably
// inspected for secrets before they are attached to an operator handoff.
func (s *Server) hasProviderCredentials() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		return true
	}
	for _, profile := range profiles {
		if profile != nil && profile.APIKey != "" {
			return true
		}
	}
	return false
}

func (s *Server) redactProviderCredentials(text string) string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return text
	}
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		return "[handoff text withheld: provider credentials could not be checked]"
	}
	for _, profile := range profiles {
		if profile != nil && profile.APIKey != "" {
			text = strings.ReplaceAll(text, profile.APIKey, "[REDACTED PROVIDER CREDENTIAL]")
		}
	}
	return text
}

// handoffText composes the operator-facing text for a hand-off and decides
// whether the staged screenshot rides along as an attachment.
//
// An image cannot be redacted the way the question text is
// (redactProviderCredentials replaces the configured API keys in text only), so
// with provider credentials configured the screenshot is named by path and left
// out of the conversation: the operator opens the staged file in the task
// workspace. The picture still reaches the human, which is the point of a
// handoff.
func handoffText(question string, att []chatAttachment, imagesWithheld bool) (string, []chatAttachment) {
	text := "OPERATOR INPUT REQUESTED: " + question
	if len(att) > 0 && imagesWithheld {
		text += " (screenshot saved at " + att[0].Path + " - open it in the task workspace)"
		att = nil
	}
	return text + " (reply here with your answer; the ask stays open until you do)", att
}

func stageAskOperatorImage(dataDir, taskID, src string) ([]chatAttachment, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	ext := strings.ToLower(filepath.Ext(src))
	if !askOperatorImageExt[ext] {
		return nil, fmt.Errorf("image_path must be a png/jpg/jpeg/webp/gif file, got %q", filepath.Base(src))
	}
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if err := os.MkdirAll(taskDir, 0o700); err != nil {
		return nil, err
	}
	// Confine reads to the caller's run directory: an absolute path may name
	// anything on the host, and a symlink inside the directory may point out.
	root, err := os.OpenRoot(taskDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	rel, err := taskRelativeImagePath(taskDir, src)
	if err != nil {
		return nil, err
	}
	st, err := root.Lstat(rel)
	if err != nil {
		return nil, fmt.Errorf("image not readable: %v", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("image_path must not be a symlink")
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("image_path must be a regular file")
	}
	if st.Size() > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(st.Size()))
	}
	if err := root.MkdirAll("uploads", 0o700); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("ask-operator-%d%s", time.Now().Unix(), ext)
	in, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	out, err := root.OpenFile(filepath.Join("uploads", name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return nil, err
	}
	return []chatAttachment{{Name: name, Path: "uploads/" + name, Size: st.Size()}}, nil
}

// taskRelativeImagePath turns src into a path relative to the task directory,
// refusing anything that resolves outside it.
func taskRelativeImagePath(taskDir, src string) (string, error) {
	rel := src
	if filepath.IsAbs(src) {
		var err error
		rel, err = filepath.Rel(taskDir, filepath.Clean(src))
		if err != nil {
			return "", fmt.Errorf("image_path must be inside the task workspace")
		}
	}
	rel = filepath.Clean(rel)
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("image_path must be inside the task workspace")
	}
	return rel, nil
}

// askOperatorScopeNote tags a question that names a host outside the task goal
// targets, so the operator sees the mismatch next to the ask. It is advisory:
// the ask still goes through.
func askOperatorScopeNote(goal, question string) string {
	goalHosts := targetHostsIn(goal)
	if len(goalHosts) == 0 {
		return question
	}
	seen := map[string]bool{}
	var notes []string
	for _, host := range targetHostsIn(question) {
		if seen[host] {
			continue
		}
		seen[host] = true
		inGoal := false
		for _, g := range goalHosts {
			if host == g || strings.HasSuffix(host, "."+g) {
				inGoal = true
				break
			}
		}
		if !inGoal {
			notes = append(notes, host)
		}
	}
	if len(notes) == 0 {
		return question
	}
	return question + "\n\n[scope note: this question names hosts outside the task goal targets: " + strings.Join(notes, ", ") + "]"
}

func targetHostsIn(text string) []string {
	var hosts []string
	for _, m := range reURL.FindAllString(text, -1) {
		if u, err := url.Parse(trimURLTail(m)); err == nil && u.Hostname() != "" {
			hosts = append(hosts, strings.ToLower(u.Hostname()))
		}
	}
	for _, m := range reIPPort.FindAllStringSubmatch(text, -1) {
		hosts = append(hosts, m[1])
	}
	spans := reURL.FindAllString(text, -1)
	for _, m := range reDomain.FindAllStringSubmatch(text, -1) {
		host := strings.ToLower(m[1])
		skip := false
		for _, s := range spans {
			if strings.Contains(strings.ToLower(s), host) {
				skip = true
				break
			}
		}
		if !skip {
			hosts = append(hosts, host)
		}
	}
	return hosts
}
