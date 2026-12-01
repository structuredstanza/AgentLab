package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/structuredstanza/cliproxyhost/internal/contract"
	"github.com/structuredstanza/cliproxyhost/internal/privacy"
)

type turnKey struct{}
type turnIdentity struct{ binding contract.Binding }

const (
	// captureActiveName is the stream the process appends to. Rotation moves it
	// aside under a stamped name, so a file an export already copied is never
	// appended to again and `lab prune` can delete it without racing the writer.
	captureActiveName = "native-sse.ndjson"
	// captureSegmentBytes bounds one segment; a long engagement rotates instead
	// of growing a single file without limit.
	captureSegmentBytes = 64 << 20
	captureQueueCap     = 256
	captureSyncInterval = 500 * time.Millisecond
)

type captureOp struct {
	line  []byte
	flush chan error
}

type captureStore struct {
	dir    string
	file   *os.File
	bw     *bufio.Writer
	size   int64
	limit  atomic.Int64
	dirty  bool
	ch     chan captureOp
	stop   chan struct{}
	done   chan struct{}

	closeOnce sync.Once
	closeErr  error

	reqMu    sync.Mutex
	requests map[requestKey][]byte
}

type requestKey struct {
	provider contract.Provider
	profile  contract.ProfileID
	model    string
	session  string
}

func newCaptureStore(root string) (*captureStore, error) {
	dir := filepath.Join(root, "captures")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	c := &captureStore{
		dir:      dir,
		ch:       make(chan captureOp, captureQueueCap),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		requests: make(map[requestKey][]byte),
	}
	c.limit.Store(captureSegmentBytes)
	if err := c.open(); err != nil {
		return nil, err
	}
	go c.writerLoop()
	return c, nil
}

func (c *captureStore) setLimit(n int64) { c.limit.Store(n) }

// open rotates whatever a previous run left behind, then starts a fresh active
// file: a restart must not append to a segment an export already captured.
func (c *captureStore) open() error {
	path := filepath.Join(c.dir, captureActiveName)
	info, err := os.Lstat(path)
	switch {
	case err == nil && !info.Mode().IsRegular():
		return errors.New("capture stream is not a regular file")
	case err == nil && info.Size() > 0:
		if err := c.rotate(path); err != nil {
			return err
		}
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	c.file = f
	c.bw = bufio.NewWriterSize(f, 64*1024)
	c.size = 0
	c.dirty = false
	return nil
}

// rotate renames the active stream to an immutable segment and syncs the
// directory so the rename survives a crash.
func (c *captureStore) rotate(path string) error {
	target, err := c.segmentName()
	if err != nil {
		return err
	}
	if err := os.Rename(path, target); err != nil {
		return err
	}
	if dir, err := os.Open(c.dir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// segmentName reserves a unique immutable name beside the active stream.
func (c *captureStore) segmentName() (string, error) {
	for attempt := range 1000 {
		name := fmt.Sprintf("native-sse-%d.ndjson", time.Now().UnixNano())
		if attempt > 0 {
			name = fmt.Sprintf("native-sse-%d-%d.ndjson", time.Now().UnixNano(), attempt)
		}
		target := filepath.Join(c.dir, name)
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		return target, nil
	}
	return "", errors.New("could not reserve a capture segment name")
}

// rotateActive flushes and closes the active stream, moves it aside and opens a new one.
func (c *captureStore) rotateActive() error {
	if c.file == nil {
		return c.open()
	}
	path := c.file.Name()
	var flushErr error
	if c.bw != nil {
		flushErr = c.bw.Flush()
	}
	syncErr := c.file.Sync()
	closeErr := c.file.Close()
	c.file = nil
	c.bw = nil
	if err := errors.Join(flushErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := c.rotate(path); err != nil {
		return err
	}
	return c.open()
}

func (c *captureStore) writerLoop() {
	defer close(c.done)
	ticker := time.NewTicker(captureSyncInterval)
	defer ticker.Stop()

	shutdown := func() {
		for {
			select {
			case op := <-c.ch:
				c.handleOp(op)
			default:
				flushErr := c.flushAndSync()
				var closeErr error
				if c.file != nil {
					closeErr = c.file.Close()
					c.file = nil
					c.bw = nil
				}
				c.closeErr = errors.Join(flushErr, closeErr)
				return
			}
		}
	}

	for {
		select {
		case <-c.stop:
			shutdown()
			return
		case op := <-c.ch:
			c.handleOp(op)
		drain:
			for {
				select {
				case next := <-c.ch:
					c.handleOp(next)
				default:
					break drain
				}
			}
			if c.bw != nil {
				_ = c.bw.Flush()
			}
		case <-ticker.C:
			if c.dirty && c.file != nil {
				_ = c.flushAndSync()
			}
		}
	}
}

func (c *captureStore) handleOp(op captureOp) {
	if op.flush != nil {
		op.flush <- c.flushAndSync()
		return
	}
	if c.file == nil || c.size >= c.limit.Load() {
		if err := c.rotateActive(); err != nil {
			return
		}
	}
	if c.bw == nil {
		c.bw = bufio.NewWriterSize(c.file, 64*1024)
	}
	n, err := c.bw.Write(op.line)
	c.size += int64(n)
	if err == nil {
		c.dirty = true
	}
}

func (c *captureStore) flushAndSync() error {
	if c.file == nil {
		return nil
	}
	if c.bw != nil {
		if err := c.bw.Flush(); err != nil {
			return err
		}
	}
	if c.dirty {
		if err := c.file.Sync(); err != nil {
			return err
		}
		c.dirty = false
	}
	return nil
}

func (c *captureStore) Flush() error {
	select {
	case <-c.stop:
		return nil
	default:
	}
	errCh := make(chan error, 1)
	select {
	case <-c.stop:
		return nil
	case c.ch <- captureOp{flush: errCh}:
	}
	select {
	case <-c.done:
		return nil
	case err := <-errCh:
		return err
	}
}

func (c *captureStore) Close() error {
	c.closeOnce.Do(func() {
		close(c.stop)
		<-c.done
	})
	return c.closeErr
}

func (c *captureStore) Record(rec privacy.Record) error {
	select {
	case <-c.stop:
		return errors.New("capture persistence failed")
	default:
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return errors.New("capture persistence failed")
	}
	line = append(line, '\n')
	if rec.Direction == privacy.DirectionRequest {
		key := requestKey{provider: rec.Provider, profile: rec.Profile, model: rec.Model, session: rec.SessionID}
		c.reqMu.Lock()
		c.requests[key] = append(c.requests[key][:0], rec.Body...)
		c.reqMu.Unlock()
	}
	select {
	case <-c.stop:
		return errors.New("capture persistence failed")
	case c.ch <- captureOp{line: line}:
		return nil
	}
}

func (c *captureStore) captured(ctx context.Context) ([]byte, bool) {
	turn, ok := ctx.Value(turnKey{}).(turnIdentity)
	if !ok {
		return nil, false
	}
	b := turn.binding
	key := requestKey{provider: b.Provider, profile: b.Profile, model: b.Model, session: b.SessionID}
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	body, ok := c.requests[key]
	if !ok {
		return nil, false
	}
	delete(c.requests, key)
	return body, true
}

func (c *captureStore) clearRequest(b contract.Binding) {
	key := requestKey{provider: b.Provider, profile: b.Profile, model: b.Model, session: b.SessionID}
	c.reqMu.Lock()
	delete(c.requests, key)
	c.reqMu.Unlock()
}
