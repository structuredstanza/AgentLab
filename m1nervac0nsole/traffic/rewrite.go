package traffic

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Capture rewrite rules. Global, operator-only, stored in the traffic index:
// a request matching every non-empty matcher is edited before the proxy forwards
// it. No enabled rule means the hook returns on its first read. Every edited
// exchange's stored response head carries an X-M1nervac0nsole-Rewrite line, so
// it can never be mistaken for what the target answered unchanged.

// RewriteRule is one operator-written capture rewrite.
type RewriteRule struct {
	ID            int64             `json:"id"`
	Name          string            `json:"name"`
	Enabled       bool              `json:"enabled"`
	MatchHost     string            `json:"match_host,omitempty"`
	MatchPath     string            `json:"match_path,omitempty"`
	MatchHeader   string            `json:"match_header,omitempty"`
	SetHeaders    map[string]string `json:"set_headers,omitempty"`
	RemoveHeaders []string          `json:"remove_headers,omitempty"`
	BodyFind      string            `json:"body_find,omitempty"`
	BodyReplace   string            `json:"body_replace,omitempty"`
	CreatedAt     int64             `json:"created_at,omitempty"`
	UpdatedAt     int64             `json:"updated_at,omitempty"`
}

// rewriteMarkerPrefix starts the stored line that marks a rewritten exchange.
const rewriteMarkerPrefix = "X-M1nervac0nsole-Rewrite: "

type rewriteSnapshot struct {
	rules []RewriteRule
}

// ValidateRewriteRule refuses a rule that could never do what its author meant.
func ValidateRewriteRule(r RewriteRule) error {
	if strings.TrimSpace(r.Name) == "" || len(r.Name) > 200 {
		return errors.New("name is required (at most 200 characters)")
	}
	if strings.ContainsAny(r.Name, "\r\n\x00") {
		return errors.New("name contains a control character")
	}
	if strings.ContainsAny(r.MatchHost+r.MatchPath+r.MatchHeader, "\r\n\x00") {
		return errors.New("a matcher contains a control character")
	}
	if len(r.SetHeaders) == 0 && len(r.RemoveHeaders) == 0 && r.BodyFind == "" {
		return errors.New("a rule needs at least one action (set header, remove header, or body replacement)")
	}
	for name, value := range r.SetHeaders {
		if !httpToken.MatchString(name) {
			return fmt.Errorf("invalid set-header name %q", name)
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("set-header %q contains a control character", name)
		}
	}
	for _, name := range r.RemoveHeaders {
		if !httpToken.MatchString(name) {
			return fmt.Errorf("invalid remove-header name %q", name)
		}
	}
	if r.BodyFind == "" && r.BodyReplace != "" {
		return errors.New("body_replace requires body_find")
	}
	return nil
}

func encodeRuleJSON(r RewriteRule) (set, remove string, err error) {
	if r.SetHeaders == nil {
		r.SetHeaders = map[string]string{}
	}
	if r.RemoveHeaders == nil {
		r.RemoveHeaders = []string{}
	}
	b, err := json.Marshal(r.SetHeaders)
	if err != nil {
		return "", "", err
	}
	rb, err := json.Marshal(r.RemoveHeaders)
	if err != nil {
		return "", "", err
	}
	return string(b), string(rb), nil
}

func decodeRule(rowID int64, name string, enabled bool, host, path, header, set, remove, find, replace string, created, updated int64) (RewriteRule, error) {
	r := RewriteRule{ID: rowID, Name: name, Enabled: enabled, MatchHost: host, MatchPath: path, MatchHeader: header,
		SetHeaders: map[string]string{}, RemoveHeaders: []string{}, BodyFind: find, BodyReplace: replace, CreatedAt: created, UpdatedAt: updated}
	if strings.TrimSpace(set) != "" {
		if err := json.Unmarshal([]byte(set), &r.SetHeaders); err != nil {
			return r, err
		}
	}
	if strings.TrimSpace(remove) != "" {
		if err := json.Unmarshal([]byte(remove), &r.RemoveHeaders); err != nil {
			return r, err
		}
	}
	return r, nil
}

const rewriteColumns = `id,name,enabled,match_host,match_path,match_header,set_headers,remove_headers,body_find,body_replace,created_at,updated_at`

// ReloadRewriteRules republishes the enabled rules the proxy applies. A read
// failure keeps the previous snapshot.
func (t *Traffic) ReloadRewriteRules() error {
	rows, err := t.db.Query(`SELECT ` + rewriteColumns + ` FROM rewrite_rules WHERE enabled=1 ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var rules []RewriteRule
	for rows.Next() {
		var id, created, updated int64
		var name, host, path, header, set, remove, find, replace string
		var enabled bool
		if err := rows.Scan(&id, &name, &enabled, &host, &path, &header, &set, &remove, &find, &replace, &created, &updated); err != nil {
			return err
		}
		r, err := decodeRule(id, name, enabled, host, path, header, set, remove, find, replace, created, updated)
		if err != nil {
			log.Printf("[traffic] rewrite rule %d not loaded: %v", id, err)
			continue
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	t.rewriteRules.Store(&rewriteSnapshot{rules: rules})
	if len(rules) > 0 {
		log.Printf("[traffic] %d capture rewrite rule(s) active", len(rules))
	}
	return nil
}

// RewriteRules lists every rule, enabled or not, for the operator page.
func (t *Traffic) RewriteRules() ([]RewriteRule, error) {
	rows, err := t.db.Query(`SELECT ` + rewriteColumns + ` FROM rewrite_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RewriteRule{}
	for rows.Next() {
		var id, created, updated int64
		var name, host, path, header, set, remove, find, replace string
		var enabled bool
		if err := rows.Scan(&id, &name, &enabled, &host, &path, &header, &set, &remove, &find, &replace, &created, &updated); err != nil {
			return nil, err
		}
		r, err := decodeRule(id, name, enabled, host, path, header, set, remove, find, replace, created, updated)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateRewriteRule stores a new rule, disabled unless the caller passes one
// already enabled, and republishes the snapshot.
func (t *Traffic) CreateRewriteRule(r RewriteRule) (RewriteRule, error) {
	if err := ValidateRewriteRule(r); err != nil {
		return RewriteRule{}, err
	}
	set, remove, err := encodeRuleJSON(r)
	if err != nil {
		return RewriteRule{}, err
	}
	now := time.Now().Unix()
	res, err := t.db.Exec(`INSERT INTO rewrite_rules(name,enabled,match_host,match_path,match_header,set_headers,remove_headers,body_find,body_replace,created_at,updated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, r.Name, r.Enabled, r.MatchHost, r.MatchPath, r.MatchHeader, set, remove, r.BodyFind, r.BodyReplace, now, now)
	if err != nil {
		return RewriteRule{}, err
	}
	r.ID, _ = res.LastInsertId()
	r.CreatedAt, r.UpdatedAt = now, now
	return r, t.ReloadRewriteRules()
}

// UpdateRewriteRule replaces one rule's fields and republishes the snapshot.
func (t *Traffic) UpdateRewriteRule(id int64, r RewriteRule) (RewriteRule, error) {
	if err := ValidateRewriteRule(r); err != nil {
		return RewriteRule{}, err
	}
	set, remove, err := encodeRuleJSON(r)
	if err != nil {
		return RewriteRule{}, err
	}
	now := time.Now().Unix()
	res, err := t.db.Exec(`UPDATE rewrite_rules SET name=?,enabled=?,match_host=?,match_path=?,match_header=?,set_headers=?,remove_headers=?,body_find=?,body_replace=?,updated_at=? WHERE id=?`,
		r.Name, r.Enabled, r.MatchHost, r.MatchPath, r.MatchHeader, set, remove, r.BodyFind, r.BodyReplace, now, id)
	if err != nil {
		return RewriteRule{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return RewriteRule{}, sql.ErrNoRows
	}
	r.ID, r.UpdatedAt = id, now
	return r, t.ReloadRewriteRules()
}

// SetRewriteRuleEnabled toggles one rule and republishes the snapshot.
func (t *Traffic) SetRewriteRuleEnabled(id int64, enabled bool) error {
	res, err := t.db.Exec(`UPDATE rewrite_rules SET enabled=?,updated_at=? WHERE id=?`, enabled, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return t.ReloadRewriteRules()
}

// DeleteRewriteRule removes one rule and republishes the snapshot.
func (t *Traffic) DeleteRewriteRule(id int64) error {
	res, err := t.db.Exec(`DELETE FROM rewrite_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return t.ReloadRewriteRules()
}

// rewriteMatches reports whether a rule applies to one request.
func (r RewriteRule) matches(host, path, headers string) bool {
	if r.MatchHost != "" && !strings.EqualFold(strings.TrimSpace(r.MatchHost), host) {
		return false
	}
	if r.MatchPath != "" && !strings.Contains(path, r.MatchPath) {
		return false
	}
	if r.MatchHeader != "" && !strings.Contains(strings.ToLower(headers), strings.ToLower(r.MatchHeader)) {
		return false
	}
	return true
}

// applyRewrite edits the flow before it is forwarded. A nil snapshot or no
// enabled rules costs one atomic read.
func (t *Traffic) applyRewrite(f *mproxy.Flow) {
	snap := t.rewriteRules.Load()
	if snap == nil || len(snap.rules) == 0 || f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	host := f.Request.URL.Hostname()
	path := f.Request.URL.Path
	headers := headerLines(f.Request.Header)
	body := f.Request.Body
	var applied []string
	for _, r := range snap.rules {
		if !r.matches(host, path, headers) {
			continue
		}
		for _, name := range r.RemoveHeaders {
			f.Request.Header.Del(name)
		}
		for name, value := range r.SetHeaders {
			f.Request.Header.Set(name, value)
		}
		if r.BodyFind != "" {
			body = bytes.ReplaceAll(body, []byte(r.BodyFind), []byte(r.BodyReplace))
		}
		applied = append(applied, r.Name)
	}
	if len(applied) == 0 {
		return
	}
	f.Request.Body = body
	t.rewriteMarks.Store(f, rewriteMarkerPrefix+strings.Join(applied, ", "))
}

// Request runs after the request body is buffered and before it is forwarded,
// which is the one point headers and body can both be edited in place.
func (s *sink) Request(f *mproxy.Flow) {
	s.t.applyRewrite(f)
}

// rewriteMark takes (and clears) the marker for a flow.
func (t *Traffic) rewriteMark(f *mproxy.Flow) string {
	if v, ok := t.rewriteMarks.LoadAndDelete(f); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
