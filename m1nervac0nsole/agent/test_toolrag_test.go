package agent

import (
	"context"
	"strings"
	"testing"

	actool "github.com/structuredstanza/norma/tool"
)

func ragTool(name, desc string) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: desc, Schema: map[string]any{"type": "object", "properties": map[string]any{}}})
}

// ragCatalog: four always-on core tools, three relevant fixtures, filler to 30.
func ragCatalog() []actool.CoreTool {
	tools := []actool.CoreTool{
		ragTool("report_finding", "record a confirmed vulnerability"),
		ragTool("record_fact", "record an observation"),
		ragTool("graph_overview", "read the graph"),
		ragTool("insert_assets", "insert assets"),
		ragTool("sqlmap_scan", "run sql injection detection against a login form"),
		ragTool("sql_injection_probe", "probe web login form for sql injection"),
		ragTool("http_request", "send an http request"),
	}
	for i := range 23 {
		tools = append(tools, ragTool("filler_tool_"+string(rune('a'+i)), "unrelated operation"))
	}
	return tools
}

func ragNames(tools []actool.CoreTool) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.Name()
	}
	return out
}

func withToolRAG(t *testing.T, enabled bool, k int) {
	t.Helper()
	SetToolRAGConfig(func() (bool, int) { return enabled, k })
	t.Cleanup(func() { SetToolRAGConfig(func() (bool, int) { return false, 0 }) })
}

// The projection keeps every bound core tool and caps the rest at N.
func TestToolRAGKeepsCoreToolsAndCapsN(t *testing.T) {
	withToolRAG(t, true, 3)
	in := ragCatalog()
	ctx := WithToolQuery(context.Background(), "find sql injection in the web login form")
	out := applyToolRAG(ctx, "worker", in, nil)

	names := map[string]bool{}
	for _, n := range ragNames(out) {
		names[n] = true
	}
	for _, core := range []string{"report_finding", "record_fact", "graph_overview", "insert_assets"} {
		if !names[core] {
			t.Fatalf("core tool %q was projected away: %v", core, ragNames(out))
		}
	}
	if len(out) != 4+3 {
		t.Fatalf("projection kept %d tools, want core(4)+k(3): %v", len(out), ragNames(out))
	}
	if !names["sqlmap_scan"] || !names["sql_injection_probe"] {
		t.Fatalf("relevant tools missing from projection: %v", ragNames(out))
	}
	// It only removes from the bound list: no new tool can appear.
	bound := map[string]bool{}
	for _, n := range ragNames(in) {
		bound[n] = true
	}
	for _, n := range ragNames(out) {
		if !bound[n] {
			t.Fatalf("projection invented unbound tool %q", n)
		}
	}
}

// Off, short catalogs, and empty queries all pass the bound list through whole.
func TestToolRAGFallbacks(t *testing.T) {
	in := ragCatalog()
	ctx := WithToolQuery(context.Background(), "sql injection")

	withToolRAG(t, false, 3)
	if got := ragNames(applyToolRAG(ctx, "worker", in, nil)); len(got) != len(in) {
		t.Fatalf("disabled projection kept %d tools, want %d", len(got), len(in))
	}

	withToolRAG(t, true, 3)
	if got := ragNames(applyToolRAG(context.Background(), "worker", in, nil)); len(got) != len(in) {
		t.Fatalf("empty query kept %d tools, want %d", len(got), len(in))
	}

	small := in[:10]
	if got := ragNames(applyToolRAG(ctx, "worker", small, nil)); len(got) != len(small) {
		t.Fatalf("small catalog kept %d tools, want %d", len(got), len(small))
	}
}

// Same query and catalog always produce the same order.
func TestToolRAGDeterministic(t *testing.T) {
	withToolRAG(t, true, 5)
	ctx := WithToolQuery(context.Background(), "sql injection web login")
	first := strings.Join(ragNames(applyToolRAG(ctx, "worker", ragCatalog(), nil)), ",")
	second := strings.Join(ragNames(applyToolRAG(ctx, "worker", ragCatalog(), nil)), ",")
	if first != second {
		t.Fatalf("non-deterministic projection:\n%s\n%s", first, second)
	}
}
