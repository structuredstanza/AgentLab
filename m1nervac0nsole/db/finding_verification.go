package db

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Machine-checked verification state of a finding (S1). It is independent of
// findings.status, which is the human triage disposition.
const (
	VerificationUnverified = "unverified"
	VerificationVerified   = "verified"
	VerificationFailed     = "failed"
)

const (
	verificationMinPOE        = 3       // L3 (actual data extracted) is the minimum for verified
	verificationMinQuoteRunes = 8       // shorter normalized quotes are ignored: "x7" proves nothing
	verificationReadCap       = 4 << 20 // bytes decoded per bound body; a quote beyond this cannot be confirmed
	verificationNoteQuoteLen  = 60
)

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationUnverified, VerificationVerified, VerificationFailed:
		return true
	}
	return false
}

// ValidPoELevel reports whether level is a declared proof-of-exploitation level.
func ValidPoELevel(level int) bool { return level >= 0 && level <= 4 }

// SetFindingVerification records the verification state and note on the
// standalone findings row. It does not touch triage status or evidence.
func (d *DB) SetFindingVerification(findingID int64, status, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, verification_note=$3 WHERE id=$1`, findingID, status, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// SetFindingProof stores the agent's S1 declaration: the exact proof lines it
// quoted and its proof-of-exploitation level. The verification state is reset
// to unverified until the quotes are checked against the bound bodies.
func (d *DB) SetFindingProof(ctx context.Context, findingID int64, quotes []string, poe int) error {
	if !ValidPoELevel(poe) {
		return fmt.Errorf("invalid poe_level %d (want 0-4)", poe)
	}
	clean := make([]string, 0, len(quotes))
	for _, q := range quotes {
		if q = strings.TrimSpace(q); q != "" {
			clean = append(clean, q)
		}
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	res, err := d.ExecContext(ctx, `UPDATE findings SET evidence_quotes=$2::jsonb, poe_level=$3, verification_status=$4, verification_note='' WHERE id=$1`,
		findingID, string(raw), poe, VerificationUnverified)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// SetFindingProof is the task-scoped convenience used by the report tool.
func (s *ExplorationStore) SetFindingProof(ctx context.Context, findingID int64, quotes []string, poe int) error {
	return s.db.SetFindingProof(ctx, findingID, quotes, poe)
}

// FindingBodyReader returns the raw captured body of one bound snapshot (the
// evidence blob the UI shows). The db layer never touches the filesystem.
type FindingBodyReader func(snapshot TrafficEvidenceSnapshot) ([]byte, error)

// VerifyFinding recomputes a finding's verification state from its declared
// evidence quotes (S1) and the response bodies bound to it, then stores it.
func (d *DB) VerifyFinding(ctx context.Context, findingID int64, readBody FindingBodyReader) (status, note string, err error) {
	var (
		quotesRaw []byte
		poe       int
	)
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(evidence_quotes,'[]'::jsonb), COALESCE(poe_level,0) FROM findings WHERE id=$1`, findingID).Scan(&quotesRaw, &poe); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrFindingNotFound
		}
		return "", "", err
	}
	var quotes []string
	_ = json.Unmarshal(quotesRaw, &quotes)
	traffic, err := d.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return "", "", err
	}
	status, note = assessFindingProof(quotes, poe, traffic.Bindings, readBody)
	if err := d.SetFindingVerification(findingID, status, note); err != nil {
		return status, note, err
	}
	return status, note, nil
}

// normalizeVerificationText trims and collapses every run of whitespace to one
// space. Case is kept: a quote must appear verbatim, not case-folded.
func normalizeVerificationText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// decodeVerificationBody undoes one layer of HTTP Content-Encoding declared in
// respHead, returning at most limit decoded bytes. Unsupported or stacked
// codings and streams that do not decode are errors: raw bytes are never
// returned in place of a failed decode.
func decodeVerificationBody(respHead string, raw []byte, limit int) (out []byte, truncated bool, err error) {
	coding := ""
	for _, line := range strings.Split(respHead, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			continue
		}
		for _, v := range strings.Split(value, ",") {
			switch v = strings.ToLower(strings.TrimSpace(v)); v {
			case "", "identity":
			case "gzip", "deflate":
				if coding != "" {
					return nil, false, errors.New("unsupported content-encoding: more than one compressed layer")
				}
				coding = v
			default:
				return nil, false, fmt.Errorf("unsupported content-encoding: %q", v)
			}
		}
	}
	if coding == "" || len(raw) == 0 {
		return raw, false, nil
	}
	var zr io.Reader
	switch {
	case coding == "gzip":
		zr, err = gzip.NewReader(bytes.NewReader(raw))
	case len(raw) >= 2 && raw[0]&0x0f == 8 && raw[0]>>4 <= 7 && (uint(raw[0])<<8|uint(raw[1]))%31 == 0:
		// HTTP "deflate" is the zlib format (RFC 9110); some servers send a bare
		// deflate stream instead, told apart by the zlib header.
		zr, err = zlib.NewReader(bytes.NewReader(raw))
	default:
		zr = flate.NewReader(bytes.NewReader(raw))
	}
	if err == nil {
		out, err = io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s body: %w", coding, err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// boundBody is one bound response body, read through the evidence store and
// normalized for the substring check.
type boundBody struct {
	text      string
	truncated bool
	nonText   bool
}

// assessFindingProof is the S1 check ported from upstream: verified only when a
// proof/verification response is bound, poe is L3 or higher, and every supplied
// quote of at least verificationMinQuoteRunes appears verbatim in a bound body.
// No quotes (or only short ones) stays unverified; a supplied quote that is not
// found is the only failed verdict. Unreadable or truncated bodies never claim
// a match and never fail the finding.
func assessFindingProof(quotes []string, poe int, bindings []FindingTrafficBinding, readBody FindingBodyReader) (string, string) {
	proofs := make([]FindingTrafficBinding, 0, len(bindings))
	for _, b := range bindings {
		if b.Role == "proof" || b.Role == "verification" {
			proofs = append(proofs, b)
		}
	}
	if len(proofs) == 0 {
		return VerificationUnverified, "no proof traffic bound"
	}
	if poe < verificationMinPOE {
		return VerificationUnverified, fmt.Sprintf("POE L%d below L3", poe)
	}
	if len(quotes) == 0 {
		return VerificationUnverified, "no evidence quotes provided"
	}
	var checked []string
	for _, q := range quotes {
		if utf8.RuneCountInString(normalizeVerificationText(q)) >= verificationMinQuoteRunes {
			checked = append(checked, q)
		}
	}
	if len(checked) == 0 {
		return VerificationUnverified, "evidence quote too short"
	}
	if readBody == nil {
		return VerificationUnverified, "bound traffic bodies are unavailable"
	}
	bodies := make([]boundBody, 0, len(proofs))
	for _, b := range proofs {
		raw, err := readBody(b.Snapshot)
		if err != nil {
			// Fail closed: an unreadable body is never a "verified" verdict.
			return VerificationUnverified, "evidence body unreadable: " + err.Error()
		}
		bb := boundBody{}
		if len(raw) > verificationReadCap {
			bb.truncated = true
			raw = raw[:verificationReadCap]
		}
		body, cut, err := decodeVerificationBody(b.Snapshot.RespHead, raw, verificationReadCap)
		if err != nil {
			return VerificationUnverified, "evidence body unreadable: " + err.Error()
		}
		if cut {
			bb.truncated = true
		}
		if bb.truncated {
			// The cap may cut a multi-byte rune: drop at most UTFMax-1 trailing bytes.
			for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(body) && len(body) > 0; i++ {
				body = body[:len(body)-1]
			}
		}
		if bytes.IndexByte(body, 0) >= 0 || !utf8.Valid(body) {
			bb.nonText = true
		} else {
			bb.text = normalizeVerificationText(string(body))
		}
		bodies = append(bodies, bb)
	}
	for _, q := range checked {
		nq := normalizeVerificationText(q)
		matched := false
		for _, bb := range bodies {
			if bb.text != "" && strings.Contains(bb.text, nq) {
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		for _, bb := range bodies {
			if bb.nonText {
				return VerificationUnverified, "non-text evidence"
			}
		}
		for _, bb := range bodies {
			if bb.truncated {
				return VerificationUnverified, "quote not found within read cap of bound evidence"
			}
		}
		return VerificationFailed, "quote not found in bound evidence: " + shortVerificationQuote(q)
	}
	return VerificationVerified, ""
}

// shortVerificationQuote returns the first verificationNoteQuoteLen runes of q.
func shortVerificationQuote(q string) string {
	r := []rune(strings.TrimSpace(q))
	if len(r) > verificationNoteQuoteLen {
		r = r[:verificationNoteQuoteLen]
	}
	return string(r)
}
