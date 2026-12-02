package server

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestChatMentionErrorsLocalized checks the user-facing @mention (citation) error responses.
// Wire token labels and agent-input snapshot markers are intentionally not checked here.
func TestChatMentionErrorsLocalized(t *testing.T) {
	// composeChatMentionMessage — a mention is present but the database is nil.
	if _, err := composeChatMentionMessage(nil, "@[finding#1]"); err == nil {
		t.Fatal("citation resolution must not pass without a DB")
	}

	// searchChatMentions — invalid kind and over-long query are rejected before
	// the database handle is touched, so &Server{} is enough to reach the branch.
	for _, q := range []string{"kind=unsupported", "q=" + url.QueryEscape(strings.Repeat("char", 201))} {
		w := httptest.NewRecorder()
		(&Server{}).searchChatMentions(w, httptest.NewRequest("GET", "/api/chat/mentions?"+q, nil))
		if w.Code != 400 {
			t.Fatalf("expected a validation failure (400) but got %d (%s)", w.Code, q)
		}
	}

	// Every mention kind must have a display label.
	for _, kind := range []string{"finding", "asset", "company", "endpoint", "ip", "app", "root_domain", "subdomain", "service"} {
		if chatMentionKindLabel[kind] == "" {
			t.Fatalf("kind label is missing: %s", kind)
		}
	}
}
