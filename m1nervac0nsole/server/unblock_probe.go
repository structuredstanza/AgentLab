package server

import (
	"context"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/netpolicy"
)

const (
	// settingAutoResumeProbe enables the unblock-probe watcher (off by default).
	settingAutoResumeProbe = "auto_resume_probe"
	// unblockProbeInterval is how often a parked task's probe is retried. A
	// probe never changes state on failure, so the cadence costs at most one
	// short dial per parked task per minute.
	unblockProbeInterval = 60 * time.Second
	// unblockProbeDialTimeout bounds one authorized dial attempt.
	unblockProbeDialTimeout = 5 * time.Second
)

// autoResumeProbeEnabled reads the setting per run through the engine.
func (s *Server) autoResumeProbeEnabled() bool {
	return s.engine != nil && s.engine.settingBool(settingAutoResumeProbe, false)
}

// runUnblockProbeLoop probes parked tasks every minute while the setting is on.
// The probe body is probeBlockedTasks, so a test drives the same path.
func (s *Server) runUnblockProbeLoop(ctx context.Context) {
	t := time.NewTicker(unblockProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.probeBlockedTasks(ctx)
		}
	}
}

// probeBlockedTasks attempts every persisted unblock probe once and resumes the
// task it unblocks. With the setting off it does nothing at all.
func (s *Server) probeBlockedTasks(ctx context.Context) {
	if !s.autoResumeProbeEnabled() || s.m == nil || s.m.PG() == nil {
		return
	}
	probes, err := s.m.PG().UnblockProbes()
	if err != nil {
		log.Printf("[unblock] read probes: %v", err)
		return
	}
	if len(probes) == 0 {
		return
	}
	for _, t := range s.m.List() {
		if t == nil || t.lifecycleSnapshot().Status != db.StatusNeedsOperator {
			continue
		}
		id, err := strconv.ParseInt(t.ID, 10, 64)
		if err != nil {
			continue
		}
		p, ok := probes[id]
		if !ok {
			continue
		}
		if s.probeBlockedTask(ctx, t, id, p) {
			return // one resume per tick: reconcileConcurrency re-reads the rest
		}
	}
}

// probeBlockedTask dials one parked task's probe through the task's own network
// policy and, on a successful connection, resumes the task exactly like the
// operator resume path (admission, status, notify) plus an activity line. A
// failed authorization or dial changes nothing.
func (s *Server) probeBlockedTask(ctx context.Context, t *Task, taskID int64, p db.UnblockProbe) bool {
	addrs, dec := s.unblockProbeAddrs(ctx, taskID, p)
	if !dec.Allow {
		log.Printf("[unblock] task %s probe %s:%d refused by the network policy: %s", t.ID, p.Host, p.Port, dec.Reason)
		return false
	}
	if err := dialUnblockProbe(ctx, addrs, p.Port); err != nil {
		log.Printf("[unblock] task %s probe %s:%d still down: %v", t.ID, p.Host, p.Port, err)
		return false
	}
	if _, err := s.applyTaskControl(t, "resume"); err != nil {
		log.Printf("[unblock] task %s probe %s:%d succeeded but resume failed: %v", t.ID, p.Host, p.Port, err)
		return false
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "auto-resume: unblock probe tcp " + net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) + " succeeded; task resumed"})
	return true
}

// unblockProbeAddrs authorizes a probe destination against the task's network
// policy and returns the addresses to dial. A hostname is resolved once and
// every answer is judged (the tcp_probe path); the address list is empty for a
// refusal. It never dials.
func (s *Server) unblockProbeAddrs(ctx context.Context, taskID int64, p db.UnblockProbe) ([]net.IP, netpolicy.Decision) {
	if s.m == nil || s.m.PG() == nil {
		return nil, netpolicy.Decision{Stage: netpolicy.StagePolicy, Reason: "no policy source configured"}
	}
	az := netpolicy.NewAuthorizer(s.m.PG())
	sess := netpolicy.Session{ID: "dial:" + strconv.FormatInt(taskID, 10), TaskID: taskID, Purpose: netpolicy.PurposeTesting}
	d := netpolicy.Destination{Host: p.Host, Port: p.Port, Protocol: "tcp"}
	if ip := net.ParseIP(p.Host); ip != nil {
		return []net.IP{ip}, az.Authorize(ctx, sess, d)
	}
	if dec := az.Authorize(ctx, sess, d); !dec.Allow {
		return nil, dec
	}
	found, err := net.DefaultResolver.LookupIPAddr(ctx, p.Host)
	if err != nil {
		return nil, netpolicy.Decision{Stage: netpolicy.StageDNS, Reason: "resolve " + p.Host + ": " + err.Error()}
	}
	addrs := make([]net.IP, 0, len(found))
	for _, f := range found {
		addrs = append(addrs, f.IP)
	}
	return addrs, az.AuthorizeResolved(ctx, sess, d, addrs)
}

// dialUnblockProbe tries every authorized address before reporting failure.
func dialUnblockProbe(ctx context.Context, addrs []net.IP, port int) error {
	var lastErr error
	for _, ip := range addrs {
		dctx, cancel := context.WithTimeout(ctx, unblockProbeDialTimeout)
		conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		cancel()
		if err == nil {
			conn.Close()
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return lastErr
}

// validUnblockProbe normalizes and range-checks a model-supplied probe before
// any policy question: only tcp, and only a plausible host/port.
func validUnblockProbe(kind, host string, port int) (db.UnblockProbe, bool) {
	p := db.UnblockProbe{Kind: strings.ToLower(strings.TrimSpace(kind)), Host: strings.TrimSpace(host), Port: port}
	if p.Kind != db.UnblockProbeTCP || p.Host == "" || p.Port < 1 || p.Port > 65535 {
		return db.UnblockProbe{}, false
	}
	return p, true
}
