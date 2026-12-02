package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/llmpool"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/traffic"
	"github.com/structuredstanza/norma/llm"
)

type runtimeStatsStubProvider struct {
	err error
}

func (p runtimeStatsStubProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.err != nil {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p runtimeStatsStubProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("ok")},
	}, "stop", llm.Usage{}, nil
}

func TestRuntimeStatsAuthAndHealth(t *testing.T) {
	s := &Server{
		m:      &Manager{dir: t.TempDir()},
		jwtKey: []byte("runtime-stats-auth-key"),
	}
	h := s.Handler()

	// Unauthenticated /api/health must remain unchanged and accessible.
	healthReq := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /api/health without auth = %d, want 200: %s", healthRec.Code, healthRec.Body.String())
	}

	// Unauthenticated /api/system/runtime-stats must be rejected.
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/system/runtime-stats", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/system/runtime-stats without auth = %d, want 401: %s", unauthRec.Code, unauthRec.Body.String())
	}

	// Invalid token must also be rejected.
	badReq := httptest.NewRequest(http.MethodGet, "/api/system/runtime-stats", nil)
	badReq.Header.Set("Authorization", "Bearer invalid.jwt.token")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/system/runtime-stats with bad token = %d, want 401: %s", badRec.Code, badRec.Body.String())
	}

	// Valid JWT token returns 200 with traffic + llm_pools shape.
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	okReq := httptest.NewRequest(http.MethodGet, "/api/system/runtime-stats", nil)
	okReq.Header.Set("Authorization", "Bearer "+tok)
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("GET /api/system/runtime-stats with auth = %d, want 200: %s", okRec.Code, okRec.Body.String())
	}

	var raw map[string]any
	if err := json.Unmarshal(okRec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw JSON: %v", err)
	}
	trafficObj, ok := raw["traffic"].(map[string]any)
	if !ok {
		t.Fatalf("missing traffic object in JSON: %v", raw)
	}
	for _, key := range []string{
		"enabled", "recorded", "failed", "streamed", "websockets",
		"spilled_blobs", "reserve_stops", "active_streams", "active_ws",
	} {
		if _, exists := trafficObj[key]; !exists {
			t.Fatalf("traffic object missing field %q: %v", key, trafficObj)
		}
	}
	poolsArr, ok := raw["llm_pools"].([]any)
	if !ok {
		t.Fatalf("llm_pools should be a JSON array, got %T (%v)", raw["llm_pools"], raw["llm_pools"])
	}
	if len(poolsArr) != 0 {
		t.Fatalf("expected empty llm_pools, got %v", poolsArr)
	}
}

func TestRuntimeStatsTrafficAndLLMPools(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.OpenWithTransport(filepath.Join(dir, "traffic"), ":0", nil)
	if err != nil {
		t.Fatalf("open traffic store: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	// Spill a >256 KiB response body via RecordExternal to exercise Traffic.Stats().
	if err := tr.RecordExternal(traffic.ExternalExchange{
		Method:       http.MethodGet,
		URL:          "https://example.test/large",
		Status:       200,
		ResponseBody: strings.Repeat("A", 260*1024),
	}); err != nil {
		t.Fatalf("RecordExternal: %v", err)
	}

	globalPool := llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "primary", Model: "m1", Rank: llmpool.RankActive, Prov: runtimeStatsStubProvider{err: errors.New("upstream: status 402: quota exhausted")}},
		{ID: 2, Name: "backup", Model: "m2", Rank: 1, Prov: runtimeStatsStubProvider{}},
	}, nil)
	if _, _, _, err := globalPool.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	}); err != nil {
		t.Fatalf("globalPool.Complete: %v", err)
	}

	bindingPool := llmpool.New([]*llmpool.Member{
		{ID: 3, Name: "bound-head", Model: "m3", Rank: llmpool.RankActive, Prov: runtimeStatsStubProvider{err: errors.New("upstream: status 503: busy")}},
		{ID: 4, Name: "bound-failover", Model: "m4", Rank: 1, Prov: runtimeStatsStubProvider{err: errors.New("upstream: status 503: busy")}},
	}, nil)
	_, _, _, _ = bindingPool.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	})

	m := &Manager{
		dir:       dir,
		traffic:   tr,
		trafficOn: true,
		tasks:     map[string]*Task{},
	}
	m.RegisterLLMPool("binding:1", bindingPool)

	s := &Server{
		m:             m,
		jwtKey:        []byte("runtime-stats-data-key"),
		llmProv:       globalPool,
		profChatPools: map[int64]uint64{},
		boundPools:    map[int64]boundPoolEntry{},
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/system/runtime-stats", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var resp runtimeStatsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Traffic.Enabled || resp.Traffic.SpilledBlobs != 1 {
		t.Fatalf("unexpected traffic stats: %+v", resp.Traffic)
	}
	if len(resp.LLMPools) != 2 {
		t.Fatalf("llm_pools len = %d, want 2: %+v", len(resp.LLMPools), resp.LLMPools)
	}
	if resp.LLMPools[0].Name != "binding:1" || resp.LLMPools[0].Requests != 1 || resp.LLMPools[0].Failovers != 1 || resp.LLMPools[0].Exhausted != 1 {
		t.Fatalf("unexpected binding pool stats: %+v", resp.LLMPools[0])
	}
	if resp.LLMPools[1].Name != "global" || resp.LLMPools[1].Requests != 1 || resp.LLMPools[1].Failovers != 1 || resp.LLMPools[1].Trips != 1 {
		t.Fatalf("unexpected global pool stats: %+v", resp.LLMPools[1])
	}
}

func TestRuntimeStatsPoolCleanupOnStopAndReload(t *testing.T) {
	p := llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "a", Model: "m1", Rank: llmpool.RankActive, Prov: runtimeStatsStubProvider{}},
		{ID: 2, Name: "b", Model: "m2", Rank: 1, Prov: runtimeStatsStubProvider{}},
	}, nil)

	m := &Manager{
		dir:   t.TempDir(),
		tasks: map[string]*Task{"42": {ID: "42"}},
	}
	s := &Server{
		m:              m,
		jwtKey:         []byte("runtime-stats-cleanup-key"),
		provCacheGen:   1,
		profChatAgents: map[int64]*agent.ChatAgent{7: {}},
		profChatPools:  map[int64]uint64{7: 1},
		boundPools:     map[int64]boundPoolEntry{7: {pool: p, gen: 1}},
		taskAgents:     map[string]*taskAgentBundle{"42": {}},
	}

	// Task-scoped pools must clear when forgetTask runs.
	m.RegisterLLMPool("task:42:worker", p)
	if got := m.LLMPoolStatsSnapshot(); len(got) != 1 {
		t.Fatalf("expected 1 registered task pool, got %d", len(got))
	}
	m.forgetTask("42", 42)
	if got := m.LLMPoolStatsSnapshot(); len(got) != 0 {
		t.Fatalf("forgetTask leaked task pool: %+v", got)
	}

	// Profile/binding pools must clear when invalidateProfileAgents runs.
	m.RegisterLLMPool("profile:7", p)
	m.RegisterLLMPool("binding:7", p)
	m.RegisterLLMPool("task:99:planner", p)
	s.invalidateProfileAgents()
	if got := m.LLMPoolStatsSnapshot(); len(got) != 0 {
		t.Fatalf("invalidateProfileAgents leaked pools: %+v", got)
	}

	// Even if profChatAgents is cleared and provCacheGen advances externally
	// (such as during activateProfile), runtime-stats pruning drops stale pools.
	s.provCacheMu.Lock()
	gen := s.provCacheGen
	s.profChatAgents = map[int64]*agent.ChatAgent{8: {}}
	s.profChatPools = map[int64]uint64{8: gen}
	s.boundPools = map[int64]boundPoolEntry{8: {pool: p, gen: gen}}
	s.provCacheMu.Unlock()
	m.RegisterLLMPool("profile:8", p)
	m.RegisterLLMPool("binding:8", p)

	s.provCacheMu.Lock()
	s.provCacheGen++
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.provCacheMu.Unlock()

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/system/runtime-stats", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var resp runtimeStatsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.LLMPools) != 0 {
		t.Fatalf("expected stale profile/binding pools to be pruned, got %+v", resp.LLMPools)
	}
}
