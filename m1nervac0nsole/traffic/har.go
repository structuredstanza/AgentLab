package traffic

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// HAR 1.2 import/export. Adapted from upstream ARTEX traffic/har.go: our index
// keeps bodies in SQLite (spilled to blobs above maxInlineBody), so both paths
// go through spill and insertExchange.

const (
	// HARVersion is the HAR specification version produced and accepted.
	HARVersion = "1.2"

	// DefaultHARMaxImportEntries caps how many entries a single import accepts.
	DefaultHARMaxImportEntries = 2000
	// DefaultHARMaxImportBytes caps total decoded request+response body bytes.
	DefaultHARMaxImportBytes int64 = 32 << 20

	// DefaultHARMaxExportEntries caps how many exchanges a single export emits.
	DefaultHARMaxExportEntries = 1000
	// DefaultHARMaxExportBytes caps total raw header + body bytes emitted.
	DefaultHARMaxExportBytes int64 = 20 << 20
	// DefaultHARMaxExportJSONBytes caps the marshaled JSON size, so a pathological
	// export stays below the 32 MiB import limit.
	DefaultHARMaxExportJSONBytes int64 = 31 << 20

	maxHARImportErrors = 50
	maxHARIDLen        = 128
)

// ErrInvalidHAR marks a malformed or unsupported HAR document (HTTP 400).
var ErrInvalidHAR = errors.New("invalid HAR")

// ErrHARTooLarge marks a HAR document over the 32 MiB import cap (HTTP 413).
var ErrHARTooLarge = errors.New("HAR document exceeds the 32 MiB limit")

// HAR is a HAR 1.2 envelope. Required HAR 1.2 fields the store does not record
// use explicit unknown placeholders (time: 0, cache: {}, timings:
// {send:-1, wait:-1, receive:-1}, cookies: [], queryString: [], headersSize: -1,
// redirectURL: "") rather than fabricated measurements.
type HAR struct {
	Log *HARLog `json:"log"`
}

type HARLog struct {
	Version         string     `json:"version"`
	Creator         HARCreator `json:"creator"`
	Entries         []HAREntry `json:"entries"`
	Truncated       bool       `json:"_truncated,omitempty"`
	TruncatedReason string     `json:"_truncatedReason,omitempty"`
	TotalMatched    int        `json:"_totalMatched,omitempty"`
}

type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type HARCache struct{}

type HARTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

type HAREntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         HARRequest  `json:"request"`
	Response        HARResponse `json:"response"`
	Cache           HARCache    `json:"cache"`
	Timings         HARTimings  `json:"timings"`
	// ExchangeID preserves the stored id so export -> import round-trips native
	// (non-har-) ids without recomputing them from content.
	ExchangeID string `json:"_m1nervac0nsoleExchangeId,omitempty"`
}

type HARRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []HARCookie  `json:"cookies"`
	Headers     []HARHeader  `json:"headers"`
	QueryString []HARParam   `json:"queryString"`
	PostData    *HARPostData `json:"postData,omitempty"`
	HeadersSize int          `json:"headersSize"`
	BodySize    int          `json:"bodySize"`
}

type HARPostData struct {
	MimeType string     `json:"mimeType,omitempty"`
	Params   []HARParam `json:"params,omitempty"`
	Text     string     `json:"text,omitempty"`
	Encoding string     `json:"encoding,omitempty"`
}

type HARParam struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	FileName    string `json:"fileName,omitempty"`
	ContentType string `json:"contentType,omitempty"`
}

type HARCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
}

type HARResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Cookies     []HARCookie `json:"cookies"`
	Headers     []HARHeader `json:"headers"`
	Content     HARContent  `json:"content"`
	RedirectURL string      `json:"redirectURL"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
}

type HARContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type HARHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HARImportOptions configures ImportHAR. Zero caps use package defaults.
type HARImportOptions struct {
	MaxEntries    int
	MaxTotalBytes int64
	// TaskID owns every imported exchange (0 records no owner).
	TaskID int64
	// AllowHost scope-checks one entry's URL before it is stored. A refusal is
	// reported per entry; nil allows every parsed http(s) URL.
	AllowHost func(u *url.URL) error
}

// HARImportError describes one entry that could not be imported.
type HARImportError struct {
	Index  int    `json:"index"`
	URL    string `json:"url,omitempty"`
	Reason string `json:"reason"`
}

// HARImportResult summarizes one ImportHAR run.
type HARImportResult struct {
	Imported  int              `json:"imported"`
	Skipped   int              `json:"skipped"`
	Failed    int              `json:"failed"`
	Truncated bool             `json:"truncated,omitempty"`
	Errors    []HARImportError `json:"errors,omitempty"`
}

// HARExportOptions configures ExportHAR. Zero caps use package defaults.
type HARExportOptions struct {
	CreatorVersion string
	MaxEntries     int
	MaxTotalBytes  int64
	MaxJSONBytes   int64
}

// HARExportMeta reports export counts and whether a cap stopped the export.
type HARExportMeta struct {
	Exported        int
	TotalMatched    int
	TotalBytes      int64
	Truncated       bool
	TruncatedReason string
}

// ImportHAR parses a HAR 1.2 document and inserts valid entries. Entries
// carrying a valid stored id preserve it; external entries get a deterministic
// har-<sha256> id, so re-importing the same file is idempotent. Imported traffic
// never passes through capture rewrite rules.
func (t *Traffic) ImportHAR(raw []byte, opts HARImportOptions) (HARImportResult, error) {
	if t == nil {
		return HARImportResult{}, errors.New("traffic store is not available")
	}
	if int64(len(raw)) > DefaultHARMaxImportBytes {
		return HARImportResult{}, ErrHARTooLarge
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultHARMaxImportEntries
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = DefaultHARMaxImportBytes
	}
	doc, err := decodeHARDocument(raw)
	if err != nil {
		return HARImportResult{}, err
	}
	if len(doc.Log.Entries) > opts.MaxEntries {
		return HARImportResult{}, fmt.Errorf("%w: HAR contains %d entries, exceeding limit of %d", ErrInvalidHAR, len(doc.Log.Entries), opts.MaxEntries)
	}

	var res HARImportResult
	addErr := func(idx int, rawURL, reason string) {
		if len(res.Errors) < maxHARImportErrors {
			res.Errors = append(res.Errors, HARImportError{Index: idx, URL: redactURLUserinfo(rawURL), Reason: reason})
		}
	}
	var totalBytes int64
	for i, entry := range doc.Log.Entries {
		parsed, err := parseHAREntry(entry)
		if err != nil {
			res.Failed++
			addErr(i, entry.Request.URL, err.Error())
			continue
		}
		if opts.AllowHost != nil {
			if err := opts.AllowHost(parsed.url); err != nil {
				res.Failed++
				addErr(i, entry.Request.URL, "host is outside the task scope: "+err.Error())
				continue
			}
		}
		entryBytes := int64(len(parsed.reqBody) + len(parsed.respBody))
		if totalBytes+entryBytes > opts.MaxTotalBytes {
			res.Truncated = true
			res.Skipped += len(doc.Log.Entries) - i
			addErr(i, entry.Request.URL, fmt.Sprintf("decoded body byte cap (%d bytes) reached; %d remaining entries skipped", opts.MaxTotalBytes, len(doc.Log.Entries)-i))
			break
		}
		inserted, err := t.insertHARExchange(parsed, opts.TaskID)
		if err != nil {
			res.Failed++
			addErr(i, entry.Request.URL, err.Error())
			continue
		}
		if !inserted {
			res.Skipped++
			continue
		}
		totalBytes += entryBytes
		res.Imported++
	}
	return res, nil
}

func decodeHARDocument(raw []byte) (HAR, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return HAR{}, fmt.Errorf("%w: empty HAR document", ErrInvalidHAR)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var doc HAR
	if err := dec.Decode(&doc); err != nil {
		return HAR{}, fmt.Errorf("%w: malformed JSON: %v", ErrInvalidHAR, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return HAR{}, fmt.Errorf("%w: malformed JSON: trailing content after HAR object", ErrInvalidHAR)
	}
	if doc.Log == nil {
		return HAR{}, fmt.Errorf("%w: missing log object", ErrInvalidHAR)
	}
	if strings.TrimSpace(doc.Log.Version) != HARVersion {
		return HAR{}, fmt.Errorf("%w: unsupported HAR version %q (expected %s)", ErrInvalidHAR, doc.Log.Version, HARVersion)
	}
	if doc.Log.Entries == nil {
		return HAR{}, fmt.Errorf("%w: missing log.entries", ErrInvalidHAR)
	}
	return doc, nil
}

type parsedHARExchange struct {
	id          string
	ts          int64
	host        string
	method      string
	urlTemplate string
	rawURL      string
	url         *url.URL
	status      int
	reqCT       string
	respCT      string
	reqHead     string
	reqBody     []byte
	respHead    string
	respBody    []byte
}

func parseHAREntry(entry HAREntry) (parsedHARExchange, error) {
	tsStr := strings.TrimSpace(entry.StartedDateTime)
	if tsStr == "" {
		return parsedHARExchange{}, errors.New("missing startedDateTime")
	}
	parsedTS, err := time.Parse(time.RFC3339Nano, tsStr)
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid startedDateTime %q", entry.StartedDateTime)
	}
	ts := parsedTS.UTC().Unix()

	rawURL := strings.TrimSpace(entry.Request.URL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return parsedHARExchange{}, fmt.Errorf("invalid request url %q", redactURLUserinfo(entry.Request.URL))
	}
	u.User = nil // never store URL credentials
	rawURL = u.String()

	method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
	if method == "" || !httpToken.MatchString(method) {
		return parsedHARExchange{}, fmt.Errorf("invalid request method %q", entry.Request.Method)
	}
	if entry.Response.Status < 0 || entry.Response.Status > 999 {
		return parsedHARExchange{}, fmt.Errorf("invalid response status %d", entry.Response.Status)
	}

	reqHeaderText, reqCT, hasReqCookie, err := formatHARHeaders(entry.Request.Headers, "Cookie")
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid request headers: %w", err)
	}
	if !hasReqCookie && len(entry.Request.Cookies) > 0 {
		cookieHeader, err := formatHARRequestCookies(entry.Request.Cookies)
		if err != nil {
			return parsedHARExchange{}, fmt.Errorf("invalid request cookies: %w", err)
		}
		reqHeaderText += cookieHeader
	}

	respHeaderText, respHeaderCT, hasRespSetCookie, err := formatHARHeaders(entry.Response.Headers, "Set-Cookie")
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid response headers: %w", err)
	}
	if !hasRespSetCookie && len(entry.Response.Cookies) > 0 {
		setCookies, err := formatHARResponseCookies(entry.Response.Cookies)
		if err != nil {
			return parsedHARExchange{}, fmt.Errorf("invalid response cookies: %w", err)
		}
		respHeaderText += setCookies
	}

	var reqBody []byte
	if entry.Request.PostData != nil {
		if entry.Request.PostData.Text != "" || len(entry.Request.PostData.Params) == 0 {
			reqBody, err = decodeHARBody(entry.Request.PostData.Text, entry.Request.PostData.Encoding)
			if err != nil {
				return parsedHARExchange{}, fmt.Errorf("invalid request postData: %w", err)
			}
			if reqCT == "" {
				reqCT = strings.TrimSpace(entry.Request.PostData.MimeType)
			}
		} else {
			reqBody = encodeHARFormParams(entry.Request.PostData.Params)
			if reqCT == "" {
				reqCT = strings.TrimSpace(entry.Request.PostData.MimeType)
				if reqCT == "" {
					reqCT = "application/x-www-form-urlencoded"
				}
			}
		}
	}
	respBody, err := decodeHARBody(entry.Response.Content.Text, entry.Response.Content.Encoding)
	if err != nil {
		return parsedHARExchange{}, fmt.Errorf("invalid response content: %w", err)
	}
	respCT := strings.TrimSpace(entry.Response.Content.MimeType)
	if respCT == "" {
		respCT = respHeaderCT
	}

	reqProto := sanitizeHARProto(entry.Request.HTTPVersion)
	respProto := sanitizeHARProto(entry.Response.HTTPVersion)
	reqHead := fmt.Sprintf("%s %s %s\n%s", method, u.RequestURI(), reqProto, reqHeaderText)
	statusText := strings.TrimSpace(entry.Response.StatusText)
	if strings.ContainsAny(statusText, "\r\n\x00") {
		return parsedHARExchange{}, errors.New("response statusText contains control characters")
	}
	respHead := fmt.Sprintf("%s %d\n%s", respProto, entry.Response.Status, respHeaderText)
	if statusText != "" {
		respHead = fmt.Sprintf("%s %d %s\n%s", respProto, entry.Response.Status, statusText, respHeaderText)
	}

	id := harExchangeID(ts, method, u.String(), entry.Response.Status, reqBody, respBody)
	if preserved := strings.TrimSpace(entry.ExchangeID); validTrafficExchangeID(preserved) {
		id = preserved
	}
	return parsedHARExchange{
		id: id, ts: ts, host: u.Hostname(), method: method,
		urlTemplate: db.TemplatePath(u.EscapedPath()), rawURL: rawURL, url: u,
		status: entry.Response.Status, reqCT: reqCT, respCT: respCT,
		reqHead: reqHead, reqBody: reqBody, respHead: respHead, respBody: respBody,
	}, nil
}

// harExchangeID derives a deterministic id from the timestamp (Unix seconds),
// method, canonical URL, status and SHA-256 digests of both bodies.
func harExchangeID(ts int64, method, rawURL string, status int, reqBody, respBody []byte) string {
	reqSum := sha256.Sum256(reqBody)
	respSum := sha256.Sum256(respBody)
	h := sha256.New()
	fmt.Fprintf(h, "%d\x00%s\x00%s\x00%d\x00%x\x00%x", ts, method, rawURL, status, reqSum, respSum)
	return "har-" + hex.EncodeToString(h.Sum(nil))
}

// validTrafficExchangeID accepts our generated ids and imported har- ids.
func validTrafficExchangeID(id string) bool {
	if id == "" || len(id) > maxHARIDLen {
		return false
	}
	for i := range len(id) {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// redactURLUserinfo strips user:pass@ from both parseable and malformed URLs.
func redactURLUserinfo(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	at := strings.LastIndex(raw, "@")
	scheme := strings.Index(raw, "://")
	if at > 0 && scheme >= 0 && at > scheme {
		return raw[:scheme+3] + raw[at+1:]
	}
	return raw
}

func formatHARHeaders(headers []HARHeader, checkHeader string) (formatted string, contentType string, hasChecked bool, err error) {
	flat := make(map[string]string, len(headers))
	var b strings.Builder
	for _, h := range headers {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			return "", "", false, errors.New("empty header name")
		}
		// HTTP/2 pseudo-headers carry no meaning outside the request line.
		if strings.HasPrefix(name, ":") {
			continue
		}
		if !httpToken.MatchString(name) {
			return "", "", false, fmt.Errorf("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return "", "", false, fmt.Errorf("header %s contains a line break or NUL byte", name)
		}
		flat[name] = h.Value
		if contentType == "" && strings.EqualFold(name, "Content-Type") {
			contentType = strings.TrimSpace(h.Value)
		}
		if checkHeader != "" && strings.EqualFold(name, checkHeader) {
			hasChecked = true
		}
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteByte('\n')
	}
	// Reuse the ingest path's header validation verbatim.
	if err := validateExternalHeaders(flat); err != nil {
		return "", "", false, err
	}
	return b.String(), contentType, hasChecked, nil
}

func formatHARRequestCookies(cookies []HARCookie) (string, error) {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			return "", errors.New("empty cookie name")
		}
		if strings.ContainsAny(name, " \t;=\r\n\x00") || strings.ContainsAny(c.Value, "\r\n\x00") {
			return "", fmt.Errorf("invalid cookie %q", name)
		}
		parts = append(parts, name+"="+c.Value)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "Cookie: " + strings.Join(parts, "; ") + "\n", nil
}

func formatHARResponseCookies(cookies []HARCookie) (string, error) {
	var b strings.Builder
	for _, c := range cookies {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			return "", errors.New("empty cookie name")
		}
		if strings.ContainsAny(name, " \t;=\r\n\x00") ||
			strings.ContainsAny(c.Value, "\r\n\x00") ||
			strings.ContainsAny(c.Path, ";\r\n\x00") ||
			strings.ContainsAny(c.Domain, ";\r\n\x00") ||
			strings.ContainsAny(c.Expires, ";\r\n\x00") {
			return "", fmt.Errorf("invalid response cookie %q", name)
		}
		b.WriteString("Set-Cookie: ")
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(c.Value)
		if c.Path != "" {
			b.WriteString("; Path=")
			b.WriteString(c.Path)
		}
		if c.Domain != "" {
			b.WriteString("; Domain=")
			b.WriteString(c.Domain)
		}
		if c.Expires != "" {
			b.WriteString("; Expires=")
			b.WriteString(c.Expires)
		}
		if c.Secure {
			b.WriteString("; Secure")
		}
		if c.HTTPOnly {
			b.WriteString("; HttpOnly")
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func encodeHARFormParams(params []HARParam) []byte {
	parts := make([]string, 0, len(params))
	for _, p := range params {
		parts = append(parts, url.QueryEscape(p.Name)+"="+url.QueryEscape(p.Value))
	}
	return []byte(strings.Join(parts, "&"))
}

func decodeHARBody(text, encoding string) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "":
		if text == "" {
			return nil, nil
		}
		return []byte(text), nil
	case "base64":
		if text == "" {
			return nil, nil
		}
		decoded, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 body: %w", err)
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("unsupported body encoding %q", encoding)
	}
}

func sanitizeHARProto(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, " \t\r\n\x00") || !strings.HasPrefix(strings.ToUpper(v), "HTTP/") {
		return "HTTP/1.1"
	}
	return v
}

// insertHARExchange inserts one exchange idempotently through the same
// spill/blob_refs/FTS path as the recorder and RecordExternal.
func (t *Traffic) insertHARExchange(ex parsedHARExchange, taskID int64) (bool, error) {
	t.blobMu.RLock()
	defer t.blobMu.RUnlock()
	var exists int
	if err := t.db.QueryRow(`SELECT 1 FROM exchanges WHERE id=?`, ex.id).Scan(&exists); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	reqB := t.spill(ex.reqBody, ex.reqCT)
	respB := t.spill(ex.respBody, ex.respCT)
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if err := t.insertExchange(ex.id, ex.ts, taskID, ex.host, ex.method, ex.urlTemplate, ex.rawURL, ex.status, ex.respCT, len(ex.reqBody), len(ex.respBody), ex.reqHead, reqB, ex.respHead, respB); err != nil {
		return false, err
	}
	return true, nil
}

type harRow struct {
	id          string
	ts          int64
	host        string
	method      string
	rawURL      string
	status      int
	contentType string
	legacyPath  string
}

// ExportHAR exports the exchange ids given, or every exchange matching f, as a
// valid HAR 1.2 document in stable chronological order (ts ASC, id ASC), capped
// by entries, raw bytes and marshaled JSON bytes. Truncation is reported in both
// the metadata and the HAR custom fields.
func (t *Traffic) ExportHAR(f PageQuery, ids []string, opts HARExportOptions) (HAR, HARExportMeta, error) {
	if t == nil {
		return HAR{}, HARExportMeta{}, errors.New("traffic store is not available")
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultHARMaxExportEntries
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = DefaultHARMaxExportBytes
	}
	if opts.MaxJSONBytes <= 0 {
		opts.MaxJSONBytes = DefaultHARMaxExportJSONBytes
	}
	creatorVer := strings.TrimSpace(opts.CreatorVersion)
	if creatorVer == "" {
		creatorVer = "dev"
	}

	matched, totalMatched, err := t.harRows(f, ids, opts.MaxEntries+1)
	if err != nil {
		return HAR{}, HARExportMeta{}, err
	}
	meta := HARExportMeta{TotalMatched: totalMatched}
	hitEntryCap := len(matched) > opts.MaxEntries
	if hitEntryCap {
		matched = matched[:opts.MaxEntries]
	}

	const envelopeMargin int64 = 512
	encodedJSONBytes := envelopeMargin
	entries := make([]HAREntry, 0, len(matched))
	for _, r := range matched {
		reqHead, reqBody, respHead, respBody, err := t.loadFullExchange(r.id, r.legacyPath)
		if err != nil {
			return HAR{}, HARExportMeta{}, err
		}
		entryRawBytes := int64(len(reqHead) + len(reqBody) + len(respHead) + len(respBody))
		if meta.TotalBytes+entryRawBytes > opts.MaxTotalBytes {
			meta.Truncated = true
			meta.TruncatedReason = "max_bytes"
			break
		}
		reqProto, reqHeaders := parseStoredRequestHead(reqHead)
		respProto, respStatusText, respHeaders := parseStoredResponseHead(respHead)

		harReq := HARRequest{
			Method: r.method, URL: redactURLUserinfo(r.rawURL), HTTPVersion: reqProto,
			Cookies: []HARCookie{}, Headers: reqHeaders, QueryString: []HARParam{},
			HeadersSize: -1, BodySize: len(reqBody),
		}
		if len(reqBody) > 0 {
			text, enc := encodeHARBody(reqBody)
			harReq.PostData = &HARPostData{MimeType: findHeaderValue(reqHeaders, "Content-Type"), Text: text, Encoding: enc}
		}
		harContent := HARContent{Size: len(respBody), MimeType: r.contentType}
		if len(respBody) > 0 {
			harContent.Text, harContent.Encoding = encodeHARBody(respBody)
		}
		harResp := HARResponse{
			Status: r.status, StatusText: respStatusText, HTTPVersion: respProto,
			Cookies: []HARCookie{}, Headers: respHeaders, Content: harContent,
			RedirectURL: "", HeadersSize: -1, BodySize: len(respBody),
		}
		entry := HAREntry{
			StartedDateTime: time.Unix(r.ts, 0).UTC().Format(time.RFC3339),
			Time:            0,
			Request:         harReq,
			Response:        harResp,
			Cache:           HARCache{},
			Timings:         HARTimings{Send: -1, Wait: -1, Receive: -1},
			ExchangeID:      r.id,
		}
		entryJSON, err := json.Marshal(entry)
		if err != nil {
			return HAR{}, HARExportMeta{}, err
		}
		if encodedJSONBytes+int64(len(entryJSON))+1 > opts.MaxJSONBytes {
			meta.Truncated = true
			meta.TruncatedReason = "max_bytes"
			break
		}
		encodedJSONBytes += int64(len(entryJSON)) + 1
		meta.TotalBytes += entryRawBytes
		entries = append(entries, entry)
	}
	if !meta.Truncated && hitEntryCap {
		meta.Truncated = true
		meta.TruncatedReason = "max_entries"
	}
	meta.Exported = len(entries)
	doc := HAR{Log: &HARLog{
		Version: HARVersion, Creator: HARCreator{Name: "m1nervac0nsole", Version: creatorVer},
		Entries: entries, Truncated: meta.Truncated, TruncatedReason: meta.TruncatedReason,
	}}
	if meta.Truncated {
		doc.Log.TotalMatched = meta.TotalMatched
	}
	return doc, meta, nil
}

// harRows selects exchange metadata either by explicit ids or by the list
// filter, in stable chronological order.
func (t *Traffic) harRows(f PageQuery, ids []string, limit int) ([]harRow, int, error) {
	if len(ids) > 0 {
		args := make([]any, 0, len(ids))
		marks := make([]string, 0, len(ids))
		seen := make(map[string]bool, len(ids))
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			marks = append(marks, "?")
			args = append(args, id)
		}
		if len(args) == 0 {
			return nil, 0, nil
		}
		q := `SELECT id,ts,host,method,url,status,content_type,path FROM exchanges WHERE id IN (` + strings.Join(marks, ",") + `) ORDER BY ts ASC, id ASC LIMIT ?`
		args = append(args, limit)
		rows, err := t.db.Query(q, args...)
		if err != nil {
			return nil, 0, err
		}
		defer rows.Close()
		out, err := scanHARRows(rows)
		return out, len(out), err
	}
	f.Sort = "ts"
	f.Order = "asc"
	var out []harRow
	page := 0
	total := 0
	for len(out) < limit {
		metas, n, err := t.Page(f, page, 500)
		if err != nil {
			return nil, 0, err
		}
		total = n
		if len(metas) == 0 {
			break
		}
		for _, m := range metas {
			out = append(out, harRow{id: m.ID, ts: m.TS, host: m.Host, method: m.Method, rawURL: m.URL, status: m.Status, contentType: m.ContentType, legacyPath: m.Path})
			if len(out) >= limit {
				break
			}
		}
		page++
	}
	return out, total, nil
}

func scanHARRows(rows *sql.Rows) ([]harRow, error) {
	var out []harRow
	for rows.Next() {
		var r harRow
		if err := rows.Scan(&r.id, &r.ts, &r.host, &r.method, &r.rawURL, &r.status, &r.contentType, &r.legacyPath); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// loadFullExchange returns one exchange's stored heads and complete bodies,
// reading spilled blobs and legacy on-disk captures.
func (t *Traffic) loadFullExchange(id, legacyPath string) (reqHead string, reqBody []byte, respHead string, respBody []byte, err error) {
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob
FROM exchange_bodies WHERE id=?`, id).Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "" {
		rb, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "request.http"))
		if readErr != nil && !os.IsNotExist(readErr) {
			return "", nil, "", nil, readErr
		}
		pb, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "response.http"))
		if readErr != nil && !os.IsNotExist(readErr) {
			return "", nil, "", nil, readErr
		}
		reqHead, reqBody = splitLegacyHTTP(rb)
		respHead, respBody = splitLegacyHTTP(pb)
		return reqHead, reqBody, respHead, respBody, nil
	}
	if err != nil {
		return "", nil, "", nil, err
	}
	if reqBlob.Valid && reqBlob.String != "" {
		if reqBody, err = t.readBlob(reqBlob.String); err != nil {
			return "", nil, "", nil, err
		}
	}
	if respBlob.Valid && respBlob.String != "" {
		if respBody, err = t.readBlob(respBlob.String); err != nil {
			return "", nil, "", nil, err
		}
	}
	return reqHead, reqBody, respHead, respBody, nil
}

func (t *Traffic) readBlob(hash string) ([]byte, error) {
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func splitLegacyHTTP(raw []byte) (string, []byte) {
	if before, after, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
		return string(before), after
	}
	if before, after, ok := bytes.Cut(raw, []byte("\n\n")); ok {
		return string(before), after
	}
	return string(raw), nil
}

// encodeHARBody returns plain text for valid NUL-free UTF-8 bodies, and base64
// otherwise so binary payloads survive export and re-import bit-for-bit.
func encodeHARBody(body []byte) (text, encoding string) {
	if utf8.Valid(body) && bytes.IndexByte(body, 0) < 0 {
		return string(body), ""
	}
	return base64.StdEncoding.EncodeToString(body), "base64"
}

func parseStoredRequestHead(raw string) (httpVersion string, headers []HARHeader) {
	headers = []HARHeader{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", headers
	}
	first := strings.TrimSpace(lines[0])
	if parts := strings.SplitN(first, " ", 3); len(parts) == 3 && strings.HasPrefix(strings.ToUpper(parts[2]), "HTTP/") {
		httpVersion = strings.TrimSpace(parts[2])
	}
	return httpVersion, appendParsedHeaders(headers, lines[1:])
}

func parseStoredResponseHead(raw string) (httpVersion, statusText string, headers []HARHeader) {
	headers = []HARHeader{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", "", headers
	}
	first := strings.TrimSpace(lines[0])
	if parts := strings.SplitN(first, " ", 3); len(parts) >= 2 && strings.HasPrefix(strings.ToUpper(parts[0]), "HTTP") {
		if strings.HasPrefix(strings.ToUpper(parts[0]), "HTTP/") {
			httpVersion = strings.TrimSpace(parts[0])
		}
		if len(parts) == 3 {
			statusText = strings.TrimSpace(parts[2])
		}
	}
	return httpVersion, statusText, appendParsedHeaders(headers, lines[1:])
}

func appendParsedHeaders(dst []HARHeader, lines []string) []HARHeader {
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name == "" || !httpToken.MatchString(name) {
			continue
		}
		dst = append(dst, HARHeader{Name: name, Value: strings.TrimSpace(line[colon+1:])})
	}
	return dst
}

func findHeaderValue(headers []HARHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// parseStoredRequest splits a stored request head into method, request URI and
// header lines. Used by replay and stream readers.
func parseStoredRequest(raw string) (method, requestURI string, headers []HARHeader) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", "", nil
	}
	parts := strings.SplitN(strings.TrimSpace(lines[0]), " ", 3)
	if len(parts) >= 2 {
		method = parts[0]
		requestURI = parts[1]
	}
	return method, requestURI, appendParsedHeaders(nil, lines[1:])
}

// headerText renders header lines in the stored raw form.
func headerText(headers []HARHeader) string {
	var b strings.Builder
	for _, h := range headers {
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteByte('\n')
	}
	return b.String()
}
