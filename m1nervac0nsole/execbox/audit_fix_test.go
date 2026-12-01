package execbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/netpolicy"
)

func TestRunCancelBeforeReadyDoesNotHang(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	client := NewClient(sock)
	_, err = client.Run(ctx, netpolicy.Session{ID: "s1", Purpose: netpolicy.PurposeTesting}, Spec{Argv: []string{"/bin/true"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run err = %v, want context.DeadlineExceeded", err)
	}
	if c := <-accepted; c != nil {
		_ = c.Close()
	}
}

func TestAppendCappedBoundsRunOnceOutput(t *testing.T) {
	var buf []byte
	var trunc bool
	buf, trunc = appendCapped(buf, []byte("hello "), 8)
	if trunc || string(buf) != "hello " {
		t.Fatalf("buf=%q trunc=%v", buf, trunc)
	}
	buf, trunc = appendCapped(buf, []byte("world!"), 8)
	if !trunc || string(buf) != "hello wo" {
		t.Fatalf("buf=%q trunc=%v", buf, trunc)
	}
}

func TestArtifactMetaIncludesTelemetryFields(t *testing.T) {
	dir := t.TempDir()
	a := newArtifact(
		ArtifactCall{Dir: dir, ToolUseID: "tu-1", Origin: OriginTool},
		netpolicy.Session{ID: "s1", TaskID: 7, ConversationID: 9, Purpose: netpolicy.PurposeTesting},
		Spec{Argv: []string{"echo", "hi"}, Dir: "/tmp"},
	)
	if a == nil {
		t.Fatal("newArtifact returned nil")
	}
	_, _ = a.Stdout().Write([]byte("hi\n"))
	ptr := a.Finish(artifactFinish{
		Outcome:   OutcomeTimeout,
		TimedOut:  true,
		Truncated: true,
		Complete:  false,
	})
	if !strings.Contains(ptr, "[exec artifact:") {
		t.Fatalf("pointer = %q", ptr)
	}
	raw, err := os.ReadFile(filepath.Join(a.dir, "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta artifactMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	if !meta.TimedOut || !meta.Truncated || meta.DurationMS < 0 {
		t.Fatalf("meta telemetry = %+v", meta)
	}
}
