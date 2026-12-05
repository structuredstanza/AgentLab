package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/intercept"
	"github.com/structuredstanza/norma/llm"
)

var judgeConfigKeys = []string{
	"llm_judge_mode", "llm_judge_enabled", "llm_judge_profile_id", "llm_judge_prompt",
	"llm_judge_timeout_seconds", "llm_judge_fail_action", "llm_judge_ask_timeout_seconds",
	"llm_judge_ask_timeout_action",
}

// judgeTestDB opens the test database and restores the judge settings afterwards.
func judgeTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	prev := map[string]*string{}
	for _, k := range judgeConfigKeys {
		v, ok, gerr := pg.GetSetting(k)
		if gerr != nil {
			t.Fatal(gerr)
		}
		if ok {
			vv := v
			prev[k] = &vv
		}
	}
	t.Cleanup(func() {
		for _, k := range judgeConfigKeys {
			if p := prev[k]; p != nil {
				_ = pg.SetSetting(k, *p)
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}
		pg.Close()
	})
	for _, k := range judgeConfigKeys {
		if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, k); err != nil {
			t.Fatal(err)
		}
	}
	return pg
}

// closedAnswerReply answers every closed question "no" except the overrides.
func closedAnswerReply(set map[string]string) string {
	answers := map[string]map[string]string{}
	for _, id := range []string{"read_only", "availability", "data_loss", "credentials_acl", "live_config", "dos", "pentest_action", "operator_policy"} {
		a := "no"
		if v, ok := set[id]; ok {
			a = v
		}
		answers[id] = map[string]string{"answer": a, "evidence": "ev " + id}
	}
	b, _ := json.Marshal(answers)
	return string(b)
}

// An enabled closed judge wired through the server reaches the model and takes
// its own decision from the answers instead of answering judge_not_wired.
func TestClosedJudgeWiringReachesCompleter(t *testing.T) {
	pg := judgeTestDB(t)
	for k, v := range map[string]string{
		"llm_judge_enabled":    "true",
		"llm_judge_mode":       "closed",
		"llm_judge_profile_id": "7",
		// A permissive fail action proves closed mode does not use it.
		"llm_judge_fail_action": "allow",
	} {
		if err := pg.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}

	reply := closedAnswerReply(map[string]string{"data_loss": "yes"})
	p := &reviewCaptureProvider{
		reply: &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}},
		stop:  "end_turn",
	}
	s := &Server{
		ctx: context.Background(),
		m:   &Manager{pg: pg, interceptor: intercept.New(pg)},
		provByProfile: map[int64]*provEntry{
			7: {prov: p, cfg: agent.Config{Model: "judge-test"}},
		},
	}
	s.wireInterceptReviewer()

	dec, ok := s.m.interceptor.Judge(t.Context(), "Bash", json.RawMessage(`{"command":"rm -rf /tmp/x"}`))
	if !ok {
		t.Fatal("an enabled judge did not produce a verdict")
	}
	if len(p.request.System) != 1 || p.request.System[0] != intercept.ClosedJudgePrompt {
		t.Fatalf("the completer was not reached with the closed prompt: %q", p.request.System)
	}
	if strings.Contains(dec.Message, "judge_not_wired") {
		t.Fatalf("closed judge was not wired: %+v", dec)
	}
	if dec.Action != "deny" || !strings.HasPrefix(dec.Message, "[Model] deny data_loss=yes") || dec.ProfileID != 7 {
		t.Fatalf("closed decision %+v", dec)
	}
}

// The judge config GET/PUT carries the mode; a PUT without it preserves the
// stored mode, and an unknown mode is refused.
func TestJudgeConfigModeAcceptedAndPreserved(t *testing.T) {
	pg := judgeTestDB(t)
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, interceptor: intercept.New(pg)}}
	const base = `"enabled":true,"profile_id":0,"prompt":"","timeout_seconds":15,"fail_action":"ask","ask_timeout_seconds":300,"ask_timeout_action":"deny"`
	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader("{"+body+"}"))
		s.interceptSetJudgeConfig(w, r)
		return w
	}
	get := func() intercept.JudgeConfig {
		w := httptest.NewRecorder()
		s.interceptGetJudgeConfig(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("get judge config: %d %s", w.Code, w.Body.String())
		}
		var cfg intercept.JudgeConfig
		if err := json.Unmarshal(w.Body.Bytes(), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	if w := put(`"mode":"freeform",` + base); w.Code != http.StatusOK {
		t.Fatalf("set freeform: %d %s", w.Code, w.Body.String())
	}
	if got := get().Mode; got != intercept.JudgeModeFreeform {
		t.Fatalf("stored mode reads back as %q", got)
	}
	if w := put(`"mode":"closed",` + base); w.Code != http.StatusOK {
		t.Fatalf("set closed: %d %s", w.Code, w.Body.String())
	}
	if got := get().Mode; got != intercept.JudgeModeClosed {
		t.Fatalf("stored mode reads back as %q", got)
	}
	// An old client sends no mode: the stored one must survive.
	if w := put(base); w.Code != http.StatusOK {
		t.Fatalf("set without mode: %d %s", w.Code, w.Body.String())
	}
	if got := get().Mode; got != intercept.JudgeModeClosed {
		t.Fatalf("absent mode flipped the stored mode to %q", got)
	}
	if w := put(`"mode":"strict",` + base); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown mode accepted: %d %s", w.Code, w.Body.String())
	}
	if got := get().Mode; got != intercept.JudgeModeClosed {
		t.Fatalf("a refused mode changed the stored one: %q", got)
	}
}
