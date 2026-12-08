package manifest

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Record is one parsed output row: a flat map of field name to scalar. Nested
// JSON is flattened with dot-joined keys so a template can name
// `info.severity` without the parser inventing a type system.
type Record map[string]any

// Parse splits a tool's output into records according to the manifest's emit
// spec. A malformed line is skipped rather than fatal: a scanner that prints a
// banner before its JSONL must still yield the rows it did print.
func (m *Manifest) Parse(output string) ([]Record, error) {
	return m.ParseReader(strings.NewReader(output))
}

// ParseReader streams output from r and splits it into records according to
// the manifest's emit spec and pre-filters (dedup_by, max_records,
// max_field_runes).
func (m *Manifest) ParseReader(r io.Reader) ([]Record, error) {
	pf := newRecordFilter(m.Emit)
	switch m.Emit.Parser {
	case "json":
		raw, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("%s: read output: %w", m.ID, err)
		}
		rows, err := m.parseJSON(string(raw))
		if err != nil {
			return nil, err
		}
		return pf.applyAll(rows), nil
	case "jsonl":
		return parseJSONL(r, m.Emit.Fields, pf)
	case "lines":
		return parseLines(r, m.Emit.Fields, pf)
	case "regex":
		return parseRegex(r, m.Emit.Pattern, m.Emit.compiledRE, m.Emit.Fields, pf)
	case "xml":
		raw, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("%s: read output: %w", m.ID, err)
		}
		rows, err := parseXML(string(raw))
		if err != nil {
			return nil, err
		}
		return pf.applyAll(rows), nil
	}
	return nil, fmt.Errorf("%s: unknown parser %q", m.ID, m.Emit.Parser)
}

type recordFilter struct {
	dedupFields   []string
	dedupSet      map[string]bool
	seen          map[string]bool
	maxRecords    int
	maxFieldRunes int
}

func newRecordFilter(e Emit) *recordFilter {
	var dedup []string
	var dedupSet map[string]bool
	for _, f := range strings.Split(e.DedupBy, ",") {
		f = strings.TrimSpace(f)
		if f != "" {
			if dedupSet == nil {
				dedupSet = map[string]bool{}
			}
			if !dedupSet[f] {
				dedupSet[f] = true
				dedup = append(dedup, f)
			}
		}
	}
	var seen map[string]bool
	if len(dedup) > 0 {
		seen = map[string]bool{}
	}
	return &recordFilter{
		dedupFields:   dedup,
		dedupSet:      dedupSet,
		seen:          seen,
		maxRecords:    e.MaxRecords,
		maxFieldRunes: e.MaxFieldRunes,
	}
}

// accept filters and normalizes one record; it returns (rec, keep, stop).
func (f *recordFilter) accept(rec Record) (Record, bool, bool) {
	if f.seen != nil {
		var kb strings.Builder
		hasKey := false
		for i, name := range f.dedupFields {
			if i > 0 {
				kb.WriteByte('\x00')
			}
			if v, ok := rec[name]; ok {
				hasKey = true
				kb.WriteString(Scalar(v))
			}
		}
		if hasKey {
			key := kb.String()
			if f.seen[key] {
				return nil, false, false
			}
			f.seen[key] = true
		}
	}
	if f.maxFieldRunes > 0 {
		for k, v := range rec {
			if f.dedupSet[k] {
				continue
			}
			if s, ok := v.(string); ok {
				rec[k] = clipFieldRunes(s, f.maxFieldRunes)
			}
		}
	}
	return rec, true, false
}

func (f *recordFilter) full(count int) bool {
	return f.maxRecords > 0 && count >= f.maxRecords
}

func (f *recordFilter) applyAll(rows []Record) []Record {
	if f.seen == nil && f.maxRecords <= 0 && f.maxFieldRunes <= 0 {
		return rows
	}
	out := make([]Record, 0, len(rows))
	for _, rec := range rows {
		if f.full(len(out)) {
			break
		}
		norm, keep, _ := f.accept(rec)
		if keep {
			out = append(out, norm)
		}
	}
	return out
}

func clipFieldRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	count := 0
	for i := range s {
		if count == max {
			return s[:i] + "..."
		}
		count++
	}
	return s
}

func (m *Manifest) parseJSON(output string) ([]Record, error) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return nil, nil
	}
	var doc any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil, fmt.Errorf("%s: output is not JSON: %w", m.ID, err)
	}
	// `records: "$"` means the document is itself the row; a path selects an
	// array inside it.
	selected := selectPath(doc, m.Emit.Records)
	rows, ok := selected.([]any)
	if !ok {
		// A single object is a one-row result, which several tools emit when
		// given one target.
		if obj, isObj := selected.(map[string]any); isObj {
			return []Record{flatten(obj, m.Emit.Fields)}, nil
		}
		return nil, nil
	}
	out := make([]Record, 0, len(rows))
	scalarField := "value"
	if len(m.Emit.Fields) > 0 {
		scalarField = m.Emit.Fields[0]
	}
	for _, row := range rows {
		switch typed := row.(type) {
		case map[string]any:
			out = append(out, flatten(typed, m.Emit.Fields))
		case string, float64, bool:
			// theHarvester reports `hosts` as plain strings; keep them rather
			// than dropping every row because it is not an object.
			out = append(out, Record{scalarField: typed})
		}
	}
	return out, nil
}

func parseJSONL(r io.Reader, fields []string, pf *recordFilter) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	// Scanners cap a line at 64 KiB by default; a nuclei row with a long
	// matched-at URL and a request dump can exceed that.
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		if pf != nil && pf.full(len(out)) {
			return out, nil
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		rec := flatten(obj, fields)
		if pf != nil {
			var keep bool
			rec, keep, _ = pf.accept(rec)
			if !keep {
				continue
			}
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("scan jsonl: %w", err)
	}
	return out, nil
}

func parseLines(r io.Reader, fields []string, pf *recordFilter) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	key := "value"
	if len(fields) > 0 {
		key = fields[0]
	}
	for sc.Scan() {
		if pf != nil && pf.full(len(out)) {
			return out, nil
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		// A lines parser keeps the value under the first declared field, so a
		// manifest still says what the value means.
		rec := Record{key: line}
		if pf != nil {
			var keep bool
			rec, keep, _ = pf.accept(rec)
			if !keep {
				continue
			}
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("scan lines: %w", err)
	}
	return out, nil
}

func parseRegex(r io.Reader, pattern string, re *regexp.Regexp, fields []string, pf *recordFilter) ([]Record, error) {
	if re == nil {
		var err error
		re, err = regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("emit.pattern: %w", err)
		}
	}
	var keepFields map[string]bool
	if len(fields) > 0 {
		keepFields = make(map[string]bool, len(fields))
		for _, f := range fields {
			keepFields[f] = true
		}
	}
	names := re.SubexpNames()
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		if pf != nil && pf.full(len(out)) {
			return out, nil
		}
		match := re.FindStringSubmatch(sc.Text())
		if match == nil {
			continue
		}
		rec := Record{}
		for i, name := range names {
			if i == 0 || name == "" || i >= len(match) {
				continue
			}
			if keepFields != nil && !keepFields[name] {
				continue
			}
			rec[name] = match[i]
		}
		if len(rec) > 0 {
			if pf != nil {
				var keep bool
				rec, keep, _ = pf.accept(rec)
				if !keep {
					continue
				}
			}
			out = append(out, rec)
		}
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("scan regex: %w", err)
	}
	return out, nil
}

// nmapRun is the subset of nmap's XML that a scan actually carries.
type nmapRun struct {
	Hosts []struct {
		Address []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames struct {
			Hostname []struct {
				Name string `xml:"name,attr"`
			} `xml:"hostname"`
		} `xml:"hostnames"`
		Ports struct {
			Port []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   string `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string `xml:"name,attr"`
					Product string `xml:"product,attr"`
					Version string `xml:"version,attr"`
				} `xml:"service"`
			} `xml:"port"`
		} `xml:"ports"`
	} `xml:"host"`
}

// parseXML handles nmap's -oX output, which is the only structured form it
// offers: the grepable -oG format flattens every port on a host into one
// comma-separated field, so a per-port fact would be impossible to derive.
func parseXML(output string) ([]Record, error) {
	var run nmapRun
	if err := xml.Unmarshal([]byte(output), &run); err != nil {
		return nil, fmt.Errorf("output is not nmap XML: %w", err)
	}
	var out []Record
	for _, h := range run.Hosts {
		addr := ""
		for _, a := range h.Address {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				addr = a.Addr
				break
			}
		}
		if addr == "" {
			continue
		}
		hostname := ""
		if len(h.Hostnames.Hostname) > 0 {
			hostname = h.Hostnames.Hostname[0].Name
		}
		for _, port := range h.Ports.Port {
			out = append(out, Record{
				"host":     addr,
				"hostname": hostname,
				"port":     port.PortID,
				"protocol": port.Protocol,
				"state":    port.State.State,
				"service":  port.Service.Name,
				"product":  port.Service.Product,
				"version":  port.Service.Version,
			})
		}
		// A host with no open ports still exists; record it so an asset sweep
		// does not silently drop a live host.
		if len(h.Ports.Port) == 0 {
			out = append(out, Record{"host": addr, "hostname": hostname, "state": "no-ports"})
		}
	}
	return out, nil
}

// selectPath walks a dotted path into a decoded JSON document. "$" is the
// document itself; an empty path is treated as "$".
func selectPath(doc any, path string) any {
	path = strings.TrimSpace(path)
	if path == "" || path == "$" {
		return doc
	}
	path = strings.TrimPrefix(path, "$.")
	cur := doc
	for _, part := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[part]
	}
	return cur
}

// flatten renders nested maps as dot-joined keys and keeps only the requested
// fields when the manifest narrowed them. A field listed but absent is simply
// not present, which lets an emit rule treat it as unresolved.
func flatten(obj map[string]any, fields []string) Record {
	if len(fields) == 0 {
		out := Record{}
		walk(obj, "", nil, out)
		return out
	}
	want := newFieldMatcher(fields)
	out := Record{}
	walk(obj, "", want, out)
	return out
}

type fieldMatcher struct {
	exact    map[string]bool
	prefixes map[string]bool
}

func newFieldMatcher(fields []string) *fieldMatcher {
	exact := make(map[string]bool, len(fields))
	prefixes := make(map[string]bool, len(fields))
	for _, f := range fields {
		exact[f] = true
		for i := 0; i < len(f); i++ {
			if f[i] == '.' {
				prefixes[f[:i]] = true
			}
		}
	}
	return &fieldMatcher{exact: exact, prefixes: prefixes}
}

func (m *fieldMatcher) keepLeaf(key string) bool {
	return m == nil || m.exact[key]
}

func (m *fieldMatcher) descend(key string) bool {
	return m == nil || m.prefixes[key] || m.exact[key]
}

func walk(obj map[string]any, prefix string, want *fieldMatcher, out Record) {
	for k, v := range obj {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if nested, ok := v.(map[string]any); ok {
			if want.descend(key) {
				walk(nested, key, want, out)
			}
			continue
		}
		// An array of objects is indexed (`ports.0.port`) so a tool that nests a
		// list, as masscan does for ports, can still be templated.
		if list, ok := v.([]any); ok {
			// Keep the joined value under the base key as well, so a manifest can
			// name `cname` without knowing the element index.
			if want.keepLeaf(key) {
				out[key] = v
			}
			if !want.descend(key) {
				continue
			}
			for i, item := range list {
				indexed := key + "." + strconv.Itoa(i)
				if nested, ok := item.(map[string]any); ok {
					if want.descend(indexed) {
						walk(nested, indexed, want, out)
					}
					continue
				}
				if want.keepLeaf(indexed) {
					out[indexed] = item
				}
			}
			continue
		}
		if want.keepLeaf(key) {
			out[key] = v
		}
	}
}

// Scalar renders a record value as the string a template produced. Numbers are
// rendered without a trailing ".0" so a port reads as 443 rather than 443.0.
func Scalar(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	case []any:
		// A tool that emits a list for a field (dnsx records, amass addresses)
		// is rendered comma-joined, which is what an emit template wants.
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = Scalar(item)
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprint(v)
}

// Interpolate resolves a `{{ record.x }}` template against one record. It
// returns false when the field is absent, so an emit rule can be skipped rather
// than emitting an empty string that would be stored as a real value.
func Interpolate(tmpl string, rec Record) (string, bool) {
	t := strings.TrimSpace(tmpl)
	if !strings.HasPrefix(t, "{{") || !strings.HasSuffix(t, "}}") {
		return tmpl, true
	}
	expr := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, "{{"), "}}"))
	name, ok := strings.CutPrefix(expr, "record.")
	if !ok {
		return "", false
	}
	// `{{ record.x? }}` marks a field as optional: a sparse tool (dnsx emits only
	// the record types it found) would otherwise lose the whole fact because one
	// field was absent.
	name = strings.TrimSuffix(name, "?")
	v, present := rec[name]
	if !present {
		return "", false
	}
	return Scalar(v), true
}

// FieldNames returns a record's keys in sorted order, for diagnostics.
func (r Record) FieldNames() []string {
	out := make([]string, 0, len(r))
	for k := range r {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
