package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Typed bbot ingestion. bbot output.json is shaped by the target and by third
// parties writing about it: a DNS record, a page, a certificate or a finding
// description can carry text addressed to an AI. This parser reads only the
// typed fields of each event (type, scope_distance, host, url, port, and the
// module names as plain strings) and validates them. The free text (data, or
// data_json, which holds the FINDING description) is kept only as one
// Go-quoted inert string: it is never parsed, and never used for scope,
// routing or an action. Every other key is ignored.
//
// Routing follows the bbot skill: scope_distance == 0 is the only case whose
// typed host may feed insert_assets. Any other value, or a missing one, makes
// the event third-party intel, which is never auto-scoped.

// bbotMaxLineBytes caps one line of a bbot JSONL file, its newline included. A
// longer line is skipped and counted, never buffered whole.
const bbotMaxLineBytes = 64 << 10

// bbotEvent is one event reduced to its typed, validated fields. A field that
// fails validation is left empty.
type bbotEvent struct {
	Type           string
	ScopeDistance  int
	Host           string
	URL            string
	Port           int
	Module         string
	ModuleSequence string
	Quoted         string // the free text as an inert Go-quoted string; "" when absent
}

// bbotIngest is the result of parsing one output.json.
type bbotIngest struct {
	InScope []bbotEvent // scope_distance == 0: the only events that may feed insert_assets
	Intel   []bbotEvent // any other scope_distance: intel only, never auto-scoped
	Skipped int         // lines that do not decode as an event
}

// bbotRawEvent lists the only keys decoded; encoding/json drops every other key.
type bbotRawEvent struct {
	Type           string          `json:"type"`
	ScopeDistance  *int            `json:"scope_distance"`
	Host           string          `json:"host"`
	URL            string          `json:"url"`
	Port           int             `json:"port"`
	Module         string          `json:"module"`
	ModuleSequence string          `json:"module_sequence"`
	Data           json.RawMessage `json:"data"`
	DataJSON       json.RawMessage `json:"data_json"`
}

var (
	bbotTokenRe = regexp.MustCompile(`^[A-Za-z0-9_.>-]{1,128}$`)
	bbotHostRe  = regexp.MustCompile(`^[a-z0-9_.-]{1,253}$`)
)

// readBbotJSONL reads bbot JSONL from r one line at a time (64 KiB cap) and
// merges the parsed events. It returns the merged result and the number of
// lines skipped for exceeding bbotMaxLineBytes.
func readBbotJSONL(r io.Reader) (bbotIngest, int, error) {
	var out bbotIngest
	oversized, err := readJSONLines(r, func(line []byte) {
		res, _ := parseBbotJSONL(bytes.NewReader(line)) // a bytes.Reader never fails
		out.InScope = append(out.InScope, res.InScope...)
		out.Intel = append(out.Intel, res.Intel...)
		out.Skipped += res.Skipped
	})
	return out, oversized, err
}

// parseBbotJSONL parses bbot JSONL output. Pure: it reads r and nothing else.
func parseBbotJSONL(r io.Reader) (bbotIngest, error) {
	var out bbotIngest
	data, err := io.ReadAll(r)
	if err != nil {
		return out, err
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var raw bbotRawEvent
		if json.Unmarshal(line, &raw) != nil {
			out.Skipped++
			continue
		}
		ev := bbotTyped(raw)
		if raw.ScopeDistance != nil && *raw.ScopeDistance == 0 {
			out.InScope = append(out.InScope, ev)
		} else {
			out.Intel = append(out.Intel, ev)
		}
	}
	return out, nil
}

// bbotTyped validates the typed fields and quotes the free text.
func bbotTyped(raw bbotRawEvent) bbotEvent {
	ev := bbotEvent{
		Type:           bbotToken(raw.Type),
		ScopeDistance:  -1,
		Module:         bbotToken(raw.Module),
		ModuleSequence: bbotToken(raw.ModuleSequence),
		Quoted:         bbotQuote(raw.Data, raw.DataJSON),
	}
	if raw.ScopeDistance != nil {
		ev.ScopeDistance = *raw.ScopeDistance
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw.Host)), ".")
	if net.ParseIP(host) != nil || bbotHostRe.MatchString(host) {
		ev.Host = host
	}
	if raw.Port > 0 && raw.Port <= 65535 {
		ev.Port = raw.Port
	}
	if u, err := url.Parse(strings.TrimSpace(raw.URL)); err == nil && ev.Host != "" &&
		(u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Hostname(), ev.Host) {
		u.User = nil // credentials never reach an asset
		ev.URL = u.String()
	}
	return ev
}

// bbotToken validates one short token field (type/module names).
func bbotToken(s string) string {
	if bbotTokenRe.MatchString(s) {
		return s
	}
	return ""
}

// bbotQuote returns the free text as one Go-quoted string: a JSON string is
// unwrapped first, an object is kept as its compact JSON text. data wins over
// data_json.
func bbotQuote(data, dataJSON json.RawMessage) string {
	absent := func(m json.RawMessage) bool {
		t := bytes.TrimSpace(m)
		return len(t) == 0 || string(t) == "null"
	}
	raw := data
	if absent(raw) {
		raw = dataJSON
	}
	if absent(raw) {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strconv.Quote(s)
	}
	var buf bytes.Buffer
	_ = json.Compact(&buf, raw) // raw is valid JSON: the whole line decoded
	return strconv.Quote(buf.String())
}

// assetItems maps the in-scope events to insert_assets items, using only the
// typed host, port and url. Intel events are never read here.
func (in bbotIngest) assetItems() []assetInputItem {
	var items []assetInputItem
	for _, ev := range in.InScope {
		if ev.Host == "" {
			continue
		}
		ip := net.ParseIP(ev.Host) != nil
		switch {
		case ev.Type == "DNS_NAME" && !ip:
			items = append(items, assetInputItem{Type: "subdomain", Domain: ev.Host})
		case ev.Type == "IP_ADDRESS" && ip:
			items = append(items, assetInputItem{Type: "ip", IP: ev.Host})
		case ev.Type == "OPEN_TCP_PORT" && ev.Port > 0:
			item := assetInputItem{Type: "service", Port: ev.Port}
			if ip {
				item.IP = ev.Host
			} else {
				item.Domain = ev.Host
			}
			items = append(items, item)
		case ev.Type == "URL" && ev.URL != "":
			items = append(items, assetInputItem{Type: "service", URL: ev.URL})
		}
	}
	return items
}

// bbotIntelFact builds the fact item for an intel event from its typed fields
// only. The free text goes in detail as the inert Go-quoted string.
func bbotIntelFact(ev bbotEvent) factItem {
	typ, dist := ev.Type, "missing"
	if typ == "" {
		typ = "untyped"
	}
	if ev.ScopeDistance >= 0 {
		dist = strconv.Itoa(ev.ScopeDistance)
	}
	summary := "bbot " + typ + " event, scope_distance " + dist + ": third-party intel, not in scope"
	if ev.Host != "" {
		summary += " (host " + ev.Host + ")"
	}
	detail := ev.Quoted
	if ev.Module != "" {
		detail = "module " + strconv.Quote(ev.Module) + " data " + ev.Quoted
	}
	return factItem{Summary: summary, Detail: detail, Source: factSourceToolOutput}
}
