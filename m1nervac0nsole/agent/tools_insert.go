package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	actool "github.com/structuredstanza/norma/tool"
)

// EmittedTarget and EmittedFact are one row a scan's emit rules produced, seen
// from the tool layer: run_tool, ingest_scan_output and the bbot reader all
// hand their parsed rows to PersistEmitted, so a scanner's findings reach the
// asset graph without the model retyping them.
type EmittedTarget struct{ Kind, Value string }

type EmittedFact struct {
	Kind string
	Data map[string]string
}

// EmittedPersist reports what one PersistEmitted call wrote.
type EmittedPersist struct {
	Assets        int
	AssetsSkipped int
	AssetErrors   []string
	Facts         int
	FactsExisting int
	FactErrors    []string
}

// PersistEmitted writes a scan's parsed rows through the same paths a model's
// tools use: assets through insert_assets (gate rules, auto-scope, pending
// scope rules, enrichment) and facts through record_fact (deduplicated against
// facts this task already holds). inputTarget is the host that was scanned; a
// fact does not carry one, and the recon chain needs it.
func (t *ToolSet) PersistEmitted(ctx context.Context, inputTarget string, targets []EmittedTarget, facts []EmittedFact) (EmittedPersist, error) {
	var out EmittedPersist
	if t.as == nil || t.ts == nil {
		return out, nil
	}
	var items []assetInputItem
	seen := map[string]bool{}
	for _, tg := range targets {
		value := strings.TrimSpace(tg.Value)
		if value == "" {
			continue
		}
		var item assetInputItem
		switch strings.ToLower(strings.TrimSpace(tg.Kind)) {
		case "subdomain", "domain":
			item = assetInputItem{Type: "subdomain", Domain: value}
		case "ip":
			item = assetInputItem{Type: "ip", IP: value}
		case "url":
			item = assetInputItem{Type: "service", URL: value}
		default:
			// cidr and anything else the asset graph does not model as a row.
			out.AssetsSkipped++
			continue
		}
		key := item.Type + "\x00" + value
		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, item)
	}
	if len(items) > 0 {
		raw, _ := json.Marshal(map[string]any{"assets": items})
		res, err := t.insertAssets().Call(ctx, raw, nil)
		if err != nil {
			return out, err
		}
		if res.IsError {
			return out, fmt.Errorf("%s", res.Flatten())
		}
		var parsed struct {
			Results []json.RawMessage `json:"results"`
			Errors  []struct {
				Error string `json:"error"`
			} `json:"errors"`
		}
		_ = json.Unmarshal([]byte(res.Flatten()), &parsed)
		out.Assets = len(parsed.Results)
		for _, e := range parsed.Errors {
			if len(out.AssetErrors) < 5 {
				out.AssetErrors = append(out.AssetErrors, e.Error)
			}
		}
	}
	inline := make([]factItem, 0, len(facts))
	for _, f := range facts {
		summary, detail := emittedFactText(f)
		inline = append(inline, factItem{Summary: summary, Detail: detail, Source: factSourceToolOutput})
	}
	written, existing, errs, err := t.recordScanFacts(inline)
	if err != nil {
		return out, err
	}
	out.Facts, out.FactsExisting, out.FactErrors = written, existing, errs
	t.noteOpenWebPorts(ctx, inputTarget, facts)
	return out, nil
}

// emittedFactText renders one emitted fact: a summary in the tool's own labels
// (values are target-shaped text, so they stay in the detail JSON) and the
// detail as compact JSON.
func emittedFactText(f EmittedFact) (summary, detail string) {
	keys := make([]string, 0, len(f.Data))
	for k := range f.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if v := strings.TrimSpace(f.Data[k]); v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	summary = strings.TrimSpace(f.Kind + " " + strings.Join(parts, " "))
	summary, _ = clipRunes(summary, 300)
	b, _ := json.Marshal(f.Data)
	return summary, string(b)
}

// noteOpenWebPorts reports the HTTP-capable open ports one emission contains to
// the recon chain hook. The fact carries only a port, so the host comes from
// the scanned input target.
func (t *ToolSet) noteOpenWebPorts(ctx context.Context, inputTarget string, facts []EmittedFact) {
	if OpenWebPortObserved == nil || t.taskID <= 0 {
		return
	}
	host := scanHostOf(inputTarget)
	if host == "" {
		return
	}
	seen := map[int]bool{}
	for _, f := range facts {
		if !strings.EqualFold(strings.TrimSpace(f.Kind), "port") || !nmapWebService(f.Data["service"]) {
			continue
		}
		port, err := strconv.Atoi(strings.TrimSpace(f.Data["port"]))
		if err != nil || port <= 0 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		OpenWebPortObserved(ctx, t.taskID, host, port)
	}
}

// assetInterceptCandidates extracts domain/IP/URL candidate strings from one asset input item to be inserted, for asset interception matching.
// The host of a URL is split out and classified, so that service/endpoint assets carrying only a URL can also be matched by domain/IP rules.
func assetInterceptCandidates(item assetInputItem) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	// A service on an IP literal stores the address in `domain`; classify it the
	// same way as the URL host below, or exact_ip/cidr rules never fire.
	if d := strings.TrimSpace(item.Domain); d != "" {
		if net.ParseIP(d) != nil {
			add(&ips, d)
		} else {
			add(&domains, d)
		}
	}
	for _, d := range item.BoundDomains {
		add(&domains, d)
	}
	add(&ips, item.IP)
	add(&ips, item.ServiceIP)
	add(&urls, item.URL)
	if item.URL != "" {
		if u, err := url.Parse(item.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// assetInputLabel returns a short identifier for one asset to be inserted, used in interception notice messages.
func assetInputLabel(item assetInputItem) string {
	typ := strings.TrimSpace(item.Type)
	var target string
	switch {
	case strings.TrimSpace(item.Domain) != "":
		target = strings.TrimSpace(item.Domain)
	case strings.TrimSpace(item.URL) != "":
		target = strings.TrimSpace(item.URL)
	case strings.TrimSpace(item.IP) != "":
		target = strings.TrimSpace(item.IP)
	case strings.TrimSpace(item.ServiceIP) != "":
		target = strings.TrimSpace(item.ServiceIP)
	default:
		target = "(unknown)"
	}
	if typ != "" {
		return fmt.Sprintf("[%s] %s", typ, target)
	}
	return target
}

// =====================================================================
// Unified asset insertion tools
// =====================================================================

// SetAssetStore wires the asset store and company store onto this ToolSet
// so the insert_assets, add_company_scope, and list_assets tools are active.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) {
	t.as = as
	t.cs = cs
}

// assetInputItem is one element of the insert_assets "assets" array.
type assetInputItem struct {
	Type string `json:"type"` // root_domain|ip|subdomain|app|service|endpoint

	// ---- root_domain / subdomain ----
	Domain      string   `json:"domain"`
	ICP         string   `json:"icp"`
	RecordType  string   `json:"record_type"`
	RecordValue []string `json:"record_value"`

	// ---- ip ----
	IP           string           `json:"ip"`
	BoundDomains []string         `json:"bound_domains"`
	OpenPorts    []db.PortService `json:"open_ports"`

	// ---- app ----
	AppName     string `json:"app_name"`
	BundleID    string `json:"bundle_id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	AppICP      string `json:"app_icp"`
	CompanyID   *int64 `json:"company_id"` // explicit company link (app only; others auto-attribute via scope)

	// ---- service (http) ----
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"` // optional enrichment IP

	// ---- service (other) ----
	Port int `json:"port"`

	// ---- endpoint ----
	Method string           `json:"method"`
	Params []map[string]any `json:"params"`
}

// insertAssets is the unified insert_assets agent tool.
func (t *ToolSet) insertAssets() actool.CoreTool {
	return writeTool(
		"insert_assets",
		"Batch-register discovered assets (root_domain, ip, subdomain, app, service, endpoint), merging auth, technologies, and params.",
		obj(map[string]any{
			// task_id is not exposed to the model: which task a worker belongs to is authoritatively assigned by the program via SetTaskID (see handler).
			"assets": map[string]any{
				"type":        "array",
				"description": "Asset array; each element is one asset record",
				"items": obj(map[string]any{
					"type": map[string]any{
						"type":        "string",
						"enum":        []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"},
						"description": "Asset type",
					},
					// root_domain / subdomain
					"domain":      str("Root domain or subdomain (required for root_domain/subdomain)"),
					"icp":         str("ICP filing number (optional)"),
					"record_type": str("DNS record type: A/AAAA/CNAME/MX etc. (optional for subdomain)"),
					"record_value": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "DNS record value list (optional for subdomain, e.g. [\"1.2.3.4\",\"2.3.4.5\"])",
					},
					// ip
					"ip": str("IP address; must be an IPv4/IPv6 address, not a hostname (use the domain field with type=subdomain for hostnames). Required for type ip; optional for service/endpoint to link the IP"),
					"bound_domains": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Domains bound to this IP (optional for type ip)",
					},
					"open_ports": map[string]any{
						"type":        "array",
						"description": "Open port list (optional for type ip)",
						"items": obj(map[string]any{
							"port":    intp("Port number"),
							"service": str("Service name, e.g. http/ssh/mysql (optional)"),
						}, "port"),
					},
					// app
					"app_name":    str("App name (required for type app)"),
					"bundle_id":   str("Bundle ID (optional for type app)"),
					"category":    str("App category (optional)"),
					"description": str("App description (optional)"),
					"app_icp":     str("App ICP filing (optional)"),
					"company_id":  intp("Owning company id (optional for type app; apps cannot be attributed by scope automatically, so it must be given explicitly. Returned by add_company_scope)"),
					// service (http)
					"url":         str("Full URL including protocol and port (required for HTTP services; service_type is set to http automatically)"),
					"status_code": intp("HTTP response status code, e.g. 200/301/403/404 (optional)"),
					"content_length": map[string]any{
						"type":        "integer",
						"description": "HTTP response body size in bytes (optional)",
					},
					"page_title":   str("Page <title> content (optional)"),
					"favicon_mmh3": str("favicon MMH3 hash (optional)"),
					"technologies": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Fingerprint/tech stack list, e.g. [\"Nginx\",\"Vue\",\"Bootstrap\"] (optional)",
					},
					"auth": map[string]any{
						"type":        "array",
						"description": "Discovered credentials; each entry has fields such as type/username/password (optional; appended, not overwritten)",
						"items":       map[string]any{"type": "object"},
					},
					// service (other, not HTTP)
					"service_name": str("Service name, e.g. ssh/mysql/redis (required when service is non-HTTP)"),
					"port":         intp("Port number (required when service is non-HTTP)"),
					// endpoint
					"method": str("HTTP method: GET/POST/PUT/PATCH/DELETE etc. (required for endpoint)"),
					"params": map[string]any{
						"type":        "array",
						"description": "Request parameter list; each entry has location (query/body/header/path), name, value, type (optional; appended, not overwritten)",
						"items":       map[string]any{"type": "object"},
					},
				}, "type"),
			},
		}, "assets"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("insert_assets is disabled: AssetStore is not initialized"), nil
			}
			var a struct {
				Assets []assetInputItem `json:"assets"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			// task_id is authoritatively assigned by the program (worker: SetTaskID) and is not accepted from the model, to avoid the model omitting or mis-passing it
			// causing assets to be left unassigned to a task or assigned to the wrong one. For callers without task context (auto/pentest/chat), t.taskID=0.
			taskID := t.taskID

			type result struct {
				Index int    `json:"index"`
				ID    int64  `json:"id"`
				Type  string `json:"type"`
			}
			type errEntry struct {
				Index int    `json:"index"`
				Error string `json:"error"`
			}

			var results []result
			var errs []errEntry

			// Asset gate rules are loaded once. A read failure must fail the
			// call, not skip the judgment: the rules are the operator's
			// authorization boundary, so "could not check" has to mean "did not
			// run" rather than "allowed everything". This is exactly the state
			// a pool-exhaustion error produces, i.e. it would fail open at the
			// worst moment.
			// Intercept rules = global ∪ task-level block; allow rules = task-level allow.
			blockRules, err := t.as.ListAssetInterceptRules()
			if err != nil {
				return actool.Errorf("asset gate rules unavailable, refusing to insert without them: " + err.Error()), nil
			}
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID)
				if err != nil {
					return actool.Errorf("task asset gate rules unavailable, refusing to insert without them: " + err.Error()), nil
				}
				blockRules = append(blockRules, tb...)
				allowRules = ta
			}

			for i, item := range a.Assets {
				// Asset gate: check block first, then allow. Rejected assets are forbidden from being inserted (skip Upsert and all subsequent side effects).
				domains, ips, urls := assetInterceptCandidates(item)
				if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
					errs = append(errs, errEntry{
						Index: i,
						Error: fmt.Sprintf("asset %s %s; insertion is forbidden", assetInputLabel(item), d.Reason),
					})
					continue
				}

				typ := strings.TrimSpace(item.Type)
				var id int64
				var err error

				switch typ {
				case "root_domain":
					id, err = t.as.UpsertRootDomain(db.UpsertRootDomainReq{
						Domain: item.Domain,
						ICP:    item.ICP,
						TaskID: taskID,
					})

				case "ip":
					// open_ports entries are the model's assertions: nothing here
					// connected to a port, so provenance is always "model". A
					// port observed by a real connection is written by the probe
					// that made the connection.
					ports := make([]db.PortService, len(item.OpenPorts))
					for i, p := range item.OpenPorts {
						p.Provenance = db.PortProvenanceModel
						ports[i] = p
					}
					id, err = t.as.UpsertIP(db.UpsertIPReq{
						IP:           item.IP,
						BoundDomains: item.BoundDomains,
						OpenPorts:    ports,
						TaskID:       taskID,
					})

				case "subdomain":
					item.RecordType = strings.ToUpper(item.RecordType)
					id, err = t.as.UpsertSubdomain(db.UpsertSubdomainReq{
						Domain:      item.Domain,
						RecordType:  item.RecordType,
						RecordValue: item.RecordValue,
						ICP:         item.ICP,
						TaskID:      taskID,
					})

				case "app":
					id, err = t.as.UpsertApp(db.UpsertAppReq{
						Name:        item.AppName,
						BundleID:    item.BundleID,
						Category:    item.Category,
						Description: item.Description,
						ICP:         item.AppICP,
						CompanyID:   item.CompanyID,
						TaskID:      taskID,
					})

				case "service":
					// distinguish HTTP vs other by presence of url
					if item.URL != "" {
						// agent may send "ip" or "service_ip" for the enrichment IP; accept both
						svcIP := item.ServiceIP
						if svcIP == "" {
							svcIP = item.IP
						}
						id, err = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
							URL:           item.URL,
							Technologies:  item.Technologies,
							StatusCode:    item.StatusCode,
							ContentLength: item.ContentLength,
							PageTitle:     item.PageTitle,
							FaviconMMH3:   item.FaviconMMH3,
							Auth:          item.Auth,
							IP:            svcIP,
							TaskID:        taskID,
						})
					} else {
						id, err = t.as.UpsertOtherService(db.UpsertOtherServiceReq{
							Domain:      item.Domain,
							IP:          item.IP,
							Port:        item.Port,
							ServiceName: item.ServiceName,
							Auth:        item.Auth,
							TaskID:      taskID,
						})
					}

				case "endpoint":
					svcIP := item.ServiceIP
					if svcIP == "" {
						svcIP = item.IP
					}
					id, err = t.as.UpsertEndpoint(db.UpsertEndpointReq{
						URL:    item.URL,
						Method: item.Method,
						Params: item.Params,
						IP:     svcIP,
						TaskID: taskID,
					})

				default:
					errs = append(errs, errEntry{Index: i, Error: "unknown type: " + typ})
					continue
				}

				if err != nil {
					errs = append(errs, errEntry{Index: i, Error: err.Error()})
					continue
				}
				results = append(results, result{Index: i, ID: id, Type: typ})
				t.writes.Assets++
				t.anchorOwner(id)
				if taskID > 0 {
					var sourceNodeID *int64
					if t.ownerNode > 0 {
						nodeID := t.ownerNode
						sourceNodeID = &nodeID
					}
					summary := "Agent registered via insert_assets"
					if t.ownerNode > 0 {
						summary = fmt.Sprintf("Worker intent #%d registered via insert_assets", t.ownerNode)
					}
					_ = t.as.SetTaskAssetSource(taskID, id, "agent", summary, sourceNodeID)
				}
				// Auto-add to test scope (source='auto'): applies only to the single item explicitly inserted at the top level of the worker, based on its
				// Type plus a conservative scope; assets derived from side-effect are not handled here, so the scope is not blindly expanded. No-op when taskID=0.
				// Independent of the coverage toggle: task_scope is the task's scope boundary (the filter baseline for list/query operations),
				// the coverage toggle only decides whether to use it as the denominator when computing metrics, not whether to accumulate the scope itself.
				svcIP := item.ServiceIP
				if svcIP == "" {
					svcIP = item.IP
				}
				_ = t.as.AddAutoScope(taskID, typ, item.Domain, item.URL, svcIP)
				if kind, value := db.DeriveScopeKind(typ, item.Domain, item.URL, svcIP); kind != "" {
					t.flagPending(kind, value)
				}
				// Async engine-side auto-completion for what was just persisted: DNS
				// for a domain, an HTTP probe for a web service. The engine re-checks
				// the destination against this task's boundary at dispatch (and again
				// for every redirect), so this call only chooses the work kind. A
				// task-less caller (auto/chat) has no boundary to check and the engine
				// drops it there rather than enriching on nobody's authority.
				t.enrichAsset(taskID, typ, id, item)
			}

			return jsonResult(map[string]any{
				"results": results,
				"errors":  errs,
			})
		},
	)
}

// enrichAsset schedules engine-side auto-completion for one asset that was just
// persisted: DNS resolution for a domain asset, an HTTP probe for a web service.
// Nothing is scheduled for an IP, app, non-HTTP service or endpoint — there is no
// new host to reach for those, and probing an endpoint URL would be contact the
// insert itself did not authorize.
//
// The destination is NOT checked here: the engine is shared by every task, so it
// re-checks the target (and every redirect) against the owning task's boundary at
// dispatch, where the task identity is still attached. No engine, no task, or an
// asset that failed to persist → nothing is scheduled.
func (t *ToolSet) enrichAsset(taskID int64, typ string, id int64, item assetInputItem) {
	if t.enrich == nil || taskID <= 0 || id <= 0 {
		return
	}
	switch typ {
	case "root_domain", "subdomain":
		if host := strings.TrimSpace(item.Domain); host != "" {
			t.enrich.ResolveDomain(taskID, id, host)
		}
	case "service":
		if rawURL := strings.TrimSpace(item.URL); rawURL != "" {
			t.enrich.ProbeSite(taskID, id, rawURL)
		}
	}
}

// addCompanyScope writes to company_scope table and triggers asset attribution.
func (t *ToolSet) addCompanyScope() actool.CoreTool {
	return writeTool(
		"add_company_scope",
		"Add domains, URLs, IPs, CIDRs (/16-/32 IPv4, /32-/128 IPv6), ICP filings, or keywords to a company's asset scope.",
		obj(map[string]any{
			"company": str("Company name (created if it does not exist, reused if it does; names are unique)"),
			"scope":   str("Asset scope, one entry per line: domain / URL / IP / CIDR / ICP filing / company keyword"),
			"reason":  str("Basis of ownership (evidence/source); always provide"),
			"logo":    str("Company logo URL (optional; applies only when the company is created)"),
		}, "company", "scope"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("add_company_scope is disabled: CompanyStore is not initialized"), nil
			}
			var a struct {
				Company string `json:"company"`
				Scope   string `json:"scope"`
				Reason  string `json:"reason"`
				Logo    string `json:"logo"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Company) == "" {
				return actool.Errorf("company must not be empty"), nil
			}
			companyID, _, err := t.cs.UpsertCompany(a.Company, a.Logo)
			if err != nil {
				return actool.Errorf("failed to create/get company: " + err.Error()), nil
			}
			lines := splitLines(a.Scope)
			added, skipped, invalid, errMsgs := t.cs.AddScope(companyID, lines, a.Reason)
			out := map[string]any{
				"company_id": companyID,
				"added":      added,
				"skipped":    skipped,
				"invalid":    invalid,
			}
			if len(errMsgs) > 0 {
				out["errors"] = errMsgs
			}
			return jsonResult(out)
		},
	)
}

// addTaskScope lets the plan agent add test scope to THE CURRENT TASK — the coverage
// denominator and the task's authorization edge. Worker discoveries are auto-scoped
// (precise host) by insertAssets; this tool is for DELIBERATELY WIDENING: pull a whole
// root domain or whole company into scope, or add a specific subdomain / ip.
func (t *ToolSet) addTaskScope() actool.CoreTool {
	return writeTool(
		"add_task_scope",
		"Add or exclude test scope entries (company, root_domain, subdomain, ip, cidr, icp, keyword) on the current task.",
		obj(map[string]any{
			"entries": map[string]any{"type": "array", "description": "Batch: [{kind, value, effect}]. kind is one of company/root_domain/subdomain/ip/cidr/icp/keyword; effect is include (default) or exclude.", "items": map[string]any{"type": "object"}},
			"kind":    str("[Single] company / root_domain / subdomain / ip / cidr / icp / keyword"),
			"value":   str("[Single] company name or id / domain / IP / CIDR / ICP filing / keyword"),
			"effect":  str("[Single] include (default) or exclude. exclude means the operator forbids this host: the tool guard refuses any call naming it, and it always wins over an include. Only root_domain / subdomain / ip / cidr can be excluded; company / icp / keyword are matched against asset attributes and are refused as exclusions."),
			"reason":  str("Reason for adding (for audit); always provide"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("add_task_scope is disabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("add_task_scope requires a task context (no current task)"), nil
			}
			type scopeEntry struct {
				Kind   string `json:"kind"`
				Value  string `json:"value"`
				Effect string `json:"effect"`
			}
			var a struct {
				Entries    []scopeEntry `json:"entries"`
				scopeEntry              // Single-item mode
				Reason     string       `json:"reason"`
			}
			if err := unmarshalArgs(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			items := a.Entries
			if len(items) == 0 {
				items = []scopeEntry{a.scopeEntry}
			}
			var added []map[string]any
			errs := map[string]string{}
			for i, e := range items {
				ts, err := t.as.AddAgentScope(t.taskID, strings.TrimSpace(e.Kind), e.Value, a.Reason, "agent", e.Effect)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				added = append(added, map[string]any{"kind": ts.Kind, "domain": ts.Domain, "net": ts.Net, "value": ts.Value, "company_id": ts.CompanyID, "effect": ts.Effect})
				if ts.Effect != "exclude" {
					v := ts.Domain
					if v == "" {
						v = ts.Net
					}
					if p := t.flagPending(ts.Kind, v); p != "" {
						added[len(added)-1]["pending_network_rule"] = p + " (network access pending operator approval)"
					}
				}
			}
			out := map[string]any{"added": added}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		},
	)
}

// listUntestedAssets lets the plan agent pull the current + directly inherited
// scope's not-yet-tested assets on demand (filter by type, paginated).
func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	return readTool(
		"list_untested_assets",
		"List paginated in-scope assets lacking fact anchors for the current and directly linked tasks.",
		obj(map[string]any{
			"type":      str("Asset type filter (optional): root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("Page number, starting at 1 (default 1)"),
			"page_size": intp("Items per page (default 10)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_untested_assets is disabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 || t.ts == nil {
				return actool.Errorf("list_untested_assets requires a task context"), nil
			}
			var a struct {
				Type     string `json:"type"`
				Page     int    `json:"page"`
				PageSize int    `json:"page_size"`
			}
			if err := unmarshalArgs(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Page = clampLimit(a.Page, 1, 100000)
			a.PageSize = clampLimit(a.PageSize, 10, 100)
			offset := (a.Page - 1) * a.PageSize
			assets, total, err := t.as.ListUntestedAssetsWithSources(t.taskID, strings.TrimSpace(a.Type), a.PageSize, offset)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"assets": assets, "total": total, "page": a.Page, "page_size": a.PageSize,
			})
		},
	)
}

// listAssets lets an agent query the asset table.
func (t *ToolSet) listAssets() actool.CoreTool {
	return readTool(
		"list_assets",
		"Query in-scope assets by id/ids or DSL filter (= fuzzy, == exact, != exclude, >/</>=/<= numeric, AND/OR) with optional type filter.",
		obj(map[string]any{
			"dsl":    str(`DSL query expression (syntax and fields in the tool description). Must be non-empty when id/ids is not given.`),
			"type":   str("Asset type filter: root_domain|ip|subdomain|app|service|endpoint (separate field; can be combined with dsl; type alone is not enough to query, dsl is still required)"),
			"id":     intp("Fetch directly by a single asset id (optional; mutually exclusive with dsl/type)"),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Fetch directly by multiple asset ids (optional; mutually exclusive with dsl/type)"},
			"limit":  intp("Maximum results, default 10 (optional)"),
			"offset": intp("Pagination offset, default 0 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_assets is disabled: AssetStore is not initialized"), nil
			}
			var a struct {
				DSL    string  `json:"dsl"`
				Type   string  `json:"type"`
				ID     int64   `json:"id"`
				IDs    []int64 `json:"ids"`
				Limit  int     `json:"limit"`
				Offset int     `json:"offset"`
			}
			if err := unmarshalArgs(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Limit = clampLimit(a.Limit, 10, 100)
			a.Offset = clampOffset(a.Offset)

			var assets []*db.Asset
			var err error
			switch {
			case a.ID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, []int64{a.ID})
			case len(a.IDs) > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, a.IDs)
			case a.DSL != "":
				assets, err = t.as.QueryDSLInScope(a.DSL, a.Type, t.taskID, a.Limit, a.Offset)
			default:
				return actool.Errorf("dsl must not be empty when id/ids is not given: unconditional queries of all assets are not allowed; provide query conditions"), nil
			}
			if err != nil {
				return actool.Errorf("DSL error: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count":  len(assets),
				"assets": assets,
			})
		},
	)
}

// listCompanies lets an agent enumerate companies (enterprises) with their scope + asset count.
func (t *ToolSet) listCompanies() actool.CoreTool {
	return readTool(
		"list_companies",
		"List companies with their scope and asset counts, optionally filtered by fuzzy name match.",
		obj(map[string]any{
			"search": str("Fuzzy filter by company name (optional, case-insensitive); leave empty to return all"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_companies is disabled: CompanyStore is not initialized"), nil
			}
			var a struct {
				Search string `json:"search"`
			}
			if err := unmarshalArgs(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			cos, err := t.cs.ListCompanies()
			if err != nil {
				return actool.Errorf("failed to query companies: " + err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Search))
			type companyOut struct {
				ID         int64    `json:"id"`
				Name       string   `json:"name"`
				AssetCount int      `json:"asset_count"`
				Scope      []string `json:"scope"`
			}
			out := make([]companyOut, 0, len(cos))
			for _, c := range cos {
				if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
					continue
				}
				scope := make([]string, 0, len(c.Scope))
				for _, r := range c.Scope {
					scope = append(scope, r.Raw)
				}
				out = append(out, companyOut{ID: c.ID, Name: c.Name, AssetCount: c.AssetCount, Scope: scope})
			}
			return jsonResult(map[string]any{"count": len(out), "companies": out})
		},
	)
}

// splitLines splits a multi-line string into non-empty trimmed lines.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// WorkerTools returns the tool set for a work agent.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	return []actool.CoreTool{
		// list_findings is kept: before reporting a vulnerability, check the vulnerabilities already confirmed in this task to avoid reporting the same one twice.
		t.listFindings(),
		t.addFinding(), t.recordFact(),
		// asset management (handlers guard nil store internally).
		// add_company_scope is not given to workers: defining the enterprise asset scope is the responsibility of planning/orchestration/Auto, while workers only perform exploration.
		t.insertAssets(), t.listAssets(),
		// tcp_probe: a direct dial, so a reachability check cannot be answered by
		// a proxy that replies before it dials. Its failures feed target_liveness.
		t.tcpProbe(), t.portScan(),
		// ingest_scan_output: parse a scanner output file the worker itself wrote
		// instead of reading (and pasting) the raw output.
		t.ingestScanOutput(),
		// record_coverage: log one coverage-ledger row (target, technique,
		// outcome) so the report can show what was tried where.
		t.recordCoverage(),
		// knowledge_lookup: cite a stable ATT&CK/WSTG/CWE id when reporting a
		// finding or coverage row.
		t.knowledgeLookup(),
		t.saveTaskCredential(), t.listTaskCredentials(),
		// Look back across work: a worker can also reuse observations from other work, to avoid duplicated effort.
		// search_all_worker_traces: no need to know the intent_id in advance; search globally by keyword for matching steps;
		// get_worker_trace: after locking onto a given work, list its steps, search within it in place, or fetch full content.
		t.searchAllWorkerTraces(), t.getWorkerTrace(),
		// node_detail: Once the worker has the intent_id / node id, it can look up the full details of that node (used together with the lookback above).
		t.nodeDetail(),
		// recall / knowledge_add / reflect: the task's operational memory. They stay
		// in the list with a nil store so the DB tool catalog seeds them (handlers
		// refuse clearly without one).
		t.recallTool(), t.knowledgeAddTool(), t.reflectTool(),
		// The following tools are still NOT given to the worker; they are reserved for the planner/main (reading context and reviewing across work items is planning responsibility,
		// worker only executes a single intent and writes back the result: list_facts / list_companies / list_worker_traces.
	}
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(), // cold-digest §6.1
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),
		// steer_work: a human can inject a corrective instruction into a running intent (work) in real time, without interrupting it or losing its progress.
		t.steerWorkTool(),
		// kill_work: the real stop (cancels the worker and waits for it to exit); steer_work above is only a next-boundary correction.
		t.killWorkTool(),
		// set_goals: a human can add a new final goal to the current task at runtime; the planner uses it to re-judge whether the task is complete.
		t.setGoals(),
		// set_constraints: the human can add to or modify operation constraints (allow/deny) for this task at runtime, bounding the planner/worker exploration scope.
		t.setConstraints(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.addCompanyScope(), t.listAssets(),
		t.addFinding(), t.recordFact(),
		t.addTaskScope(),
		// list_untested_assets: On demand, list untested assets within this task's scope (by type, with pagination), and decide on supplementary testing yourself.
		t.listUntestedAssets(),
		// recall / knowledge_add: the operator interface reads and records reusable
		// knowledge (reflect is worker/planner only — an intent's own lesson).
		t.recallTool(), t.knowledgeAddTool(),
	}
}

// AllDomainTools returns the union of all domain tools across all agent types,
// deduped by name (mainagent order wins). Used by the server to build a registry
// for injecting domain tools into agents (Auto, custom) that don't own a per-task
// ToolSet. The caller provides real stores; tools are callable at taskID=0 scope.
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	seen := map[string]bool{}
	var out []actool.CoreTool
	all := append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...)
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
