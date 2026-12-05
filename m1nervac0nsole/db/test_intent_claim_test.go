package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// S3c: two claimers race for one intent; only the claim token's holder can
// settle it, and a wrong-token heartbeat or settle writes nothing.
func TestClaimFenceLetsOnlyTokenHolderSettle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("claim fence", "one intent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)

	id, err := es.AddIntent(map[string]any{"summary": "single direction"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := es.ClaimIntentToken(id, "worker-1")
	if err != nil || token == 0 {
		t.Fatalf("first claim: token=%d err=%v", token, err)
	}
	if second, err := es.ClaimIntentToken(id, "worker-2"); err != nil || second != 0 {
		t.Fatalf("second claim must be refused: token=%d err=%v", second, err)
	}

	// A different token cannot renew or settle: both are rejected and the row is
	// untouched and still owned by worker-1.
	if err := es.HeartbeatIntentClaim(id, token+1); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("heartbeat with a foreign token = %v, want ErrIntentClaimLost", err)
	}
	if err := es.SettleIntentClaim(id, token+1, "done"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("settle with a foreign token = %v, want ErrIntentClaimLost", err)
	}
	node, err := es.GetNode(id)
	if err != nil || node == nil || node.State != "running" {
		t.Fatalf("intent after rejected writes = %+v (err %v), want running", node, err)
	}

	// The holder can renew and settle.
	if err := es.HeartbeatIntentClaim(id, token); err != nil {
		t.Fatalf("holder heartbeat: %v", err)
	}
	if err := es.SettleIntentClaim(id, token, "done"); err != nil {
		t.Fatalf("holder settle: %v", err)
	}
	if node, _ := es.GetNode(id); node == nil || node.State != "done" {
		t.Fatalf("intent state = %+v, want done", node)
	}
	var current sql.NullInt64
	if err := d.QueryRow(`SELECT claim_token FROM exploration_nodes WHERE id=$1`, id).Scan(&current); err != nil {
		t.Fatal(err)
	}
	if current.Valid {
		t.Fatalf("claim_token = %d after settle, want NULL", current.Int64)
	}
}

// A running intent whose heartbeat stopped past the TTL is swept back to open;
// a fresh claim is left alone and the expired holder is fenced out.
func TestExpiredClaimSweptFreshClaimKept(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("claim sweep", "two intents")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)

	freshID, err := es.AddIntent(map[string]any{"summary": "fresh"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	staleID, err := es.AddIntent(map[string]any{"summary": "stale"}, 4, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.ClaimIntentToken(freshID, "worker-live"); err != nil {
		t.Fatal(err)
	}
	staleToken, err := es.ClaimIntentToken(staleID, "worker-dead")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET last_heartbeat_at = now() - ($2 * INTERVAL '1 second') WHERE id=$1`,
		staleID, IntentClaimTTL.Seconds()+1); err != nil {
		t.Fatal(err)
	}

	n, err := es.ResetRunningIntents()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("swept %d intents, want exactly the expired one", n)
	}
	if node, _ := es.GetNode(freshID); node == nil || node.State != "running" {
		t.Fatalf("fresh claim = %+v, want still running", node)
	}
	if node, _ := es.GetNode(staleID); node == nil || node.State != "open" {
		t.Fatalf("expired claim = %+v, want open", node)
	}
	if err := es.SettleIntentClaim(staleID, staleToken, "done"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("settle after takeover = %v, want ErrIntentClaimLost", err)
	}
}

// churn_intercept_threshold: N exhausted intents on one asset reject a new
// intent bound to it, and the block lifts when those intents leave exhausted.
func TestChurnInterceptThresholdBlocksNewIntentOnExhaustedAsset(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	prior, found, err := d.GetSetting(SettingChurnInterceptThreshold)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if found {
			_ = d.SetSetting(SettingChurnInterceptThreshold, prior)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingChurnInterceptThreshold)
		}
	})
	if err := d.SetSetting(SettingChurnInterceptThreshold, "1"); err != nil {
		t.Fatal(err)
	}

	expID, err := d.CreateExploration("churn gate", "asset exhaustion")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)

	var assetA, assetB int64
	suffix := time.Now().UnixNano()
	if err := d.QueryRow(`INSERT INTO assets(type, ip) VALUES('ip',$1) RETURNING id`,
		fmt.Sprintf("10.205.%d.%d", suffix%250, (suffix/250)%250)).Scan(&assetA); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type, ip) VALUES('ip',$1) RETURNING id`,
		fmt.Sprintf("10.206.%d.%d", suffix%250, (suffix/250)%250)).Scan(&assetB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id IN ($1,$2)`, assetA, assetB) })

	first, err := es.AddIntent(map[string]any{"summary": "first attempt"}, 5, []int64{assetA}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(first, "exhausted"); err != nil {
		t.Fatal(err)
	}

	if _, err := es.AddIntent(map[string]any{"summary": "same approach again"}, 5, []int64{assetA}, "planner"); err == nil {
		t.Fatal("new intent on a churned asset was accepted, want a clear rejection")
	} else if !strings.Contains(err.Error(), "ended exhausted") || !strings.Contains(err.Error(), SettingChurnInterceptThreshold) {
		t.Fatalf("churn rejection = %q, want the exhausted count and the setting named", err)
	}
	if _, err := es.AddIntent(map[string]any{"summary": "other asset"}, 5, []int64{assetB}, "planner"); err != nil {
		t.Fatalf("intent on an unaffected asset was rejected: %v", err)
	}
	// The operator clearing the exhausted intent (rerun) lifts the block.
	if ok, err := es.ReopenIntent(first); err != nil || !ok {
		t.Fatalf("reopen exhausted intent: ok=%v err=%v", ok, err)
	}
	if _, err := es.AddIntent(map[string]any{"summary": "same approach after rerun"}, 5, []int64{assetA}, "planner"); err != nil {
		t.Fatalf("intent after the operator cleared the block: %v", err)
	}
}
