package agent

import (
	"context"
	"strings"
	"testing"
)

// The session id becomes a directory and a transcript filename, so a traversal
// attempt must be refused before any file is created.
func TestChatRejectsInvalidSessionID(t *testing.T) {
	dir := t.TempDir()
	c := NewChatAgent(nil, "m", dir, nil, 0)
	for _, id := range []string{"", "../escape", "a/b", strings.Repeat("x", 65), "sess id"} {
		if _, err := c.Chat(context.Background(), "assistant", id, "hi", 1, 0, false, nil); err == nil || !strings.Contains(err.Error(), "invalid chat session id") {
			t.Fatalf("session id %q was accepted: %v", id, err)
		}
	}
}
