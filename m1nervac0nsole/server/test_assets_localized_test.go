package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAssetResponsesLocalized drives the attachTaskAssets request validators that return before
// any database access and confirms the error status. The scope/asset_ids conflict guard returns
// before s.m.Assets() is read and MaxBytesReader trips mid-decode, so a Manager holding only the
// task map reaches both paths.
func TestAssetResponsesLocalized(t *testing.T) {
	s := &Server{m: &Manager{tasks: map[string]*Task{"1": {ID: "1"}}}}

	// attachTaskAssets — scope and asset_ids may not be submitted together.
	conflictReq := httptest.NewRequest(http.MethodPost, "/api/tasks/1/assets",
		strings.NewReader(`{"scope":["example.com"],"asset_ids":[1]}`))
	conflictReq.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.attachTaskAssets(rec, conflictReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("scope+asset_ids status=%d, want 400 (body %s)", rec.Code, rec.Body.String())
	}

	// attachTaskAssets — an oversized body trips MaxBytesReader during decode.
	bigReq := httptest.NewRequest(http.MethodPost, "/api/tasks/1/assets",
		strings.NewReader(`{"source_summary":"`+strings.Repeat("a", maxTaskAssetRequestBytes+1)+`"}`))
	bigReq.SetPathValue("id", "1")
	rec = httptest.NewRecorder()
	s.attachTaskAssets(rec, bigReq)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("task asset too-large status=%d, want 413 (body %s)", rec.Code, rec.Body.String())
	}
}
