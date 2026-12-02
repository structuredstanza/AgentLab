package server

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

// chatupload.go handler tests: upload error responses and their HTTP status codes.

// TestChatUploadHandlerResponses checks status and error bodies on the chatUpload path without DB access.
func TestChatUploadHandlerResponses(t *testing.T) {
	// A multipart body that has only fields and no "file" — ParseMultipartForm succeeds, but there are 0 files.
	noFileBody := func() (*bytes.Buffer, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("other", "x")
		_ = mw.Close()
		return &buf, mw.FormDataContentType()
	}

	t.Run("scope-invalid", func(t *testing.T) {
		s := &Server{}
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=bogus&id=x", nil)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status code = %d, expected 400 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("bad-id", func(t *testing.T) {
		s := &Server{}
		// Since scope=session (not a task), return from the id validation before touching the Manager.
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=../evil", nil)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status code = %d, expected 400 (body %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("no-file", func(t *testing.T) {
		s := &Server{m: &Manager{dir: t.TempDir()}}
		body, ctype := noFileBody()
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=sess1", body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status code = %d, expected 400 (body %q)", rec.Code, rec.Body.String())
		}
	})
}
