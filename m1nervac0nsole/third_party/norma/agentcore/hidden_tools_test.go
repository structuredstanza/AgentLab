package agentcore

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/structuredstanza/norma/permission"
	"github.com/structuredstanza/norma/tool"
)

type testHiddenTool struct {
	tool.CoreTool
	hidden bool
}

func (h testHiddenTool) IsHiddenAlias() bool { return h.hidden }

func newNoopCoreTool(name, desc string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        name,
		Description: desc,
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			return tool.Text("ok:" + name), nil
		},
	})
}

func TestPartitionDeferredAndHidden(t *testing.T) {
	core := newNoopCoreTool("core_tool", "always loaded")
	extra := newNoopCoreTool("extra_tool", "discoverable deferred tool")
	alias := testHiddenTool{CoreTool: newNoopCoreTool("legacy_alias", "hidden compatibility alias"), hidden: true}

	s := NewSession(Options{
		Tools:         []tool.CoreTool{core, extra, alias},
		DeferredTools: []string{"extra_tool", "legacy_alias"},
		HiddenTools:   []string{"explicit_hidden"},
	})
	defer s.Close()

	if len(s.deferredTools) != 1 || s.deferredTools[0] != "extra_tool" {
		t.Fatalf("deferredTools = %v, want [extra_tool]", s.deferredTools)
	}
	if len(s.hiddenTools) != 2 {
		t.Fatalf("hiddenTools = %v, want 2 entries", s.hiddenTools)
	}
	if _, ok := s.registry.Get("legacy_alias"); !ok {
		t.Fatal("legacy_alias missing from registry")
	}
	if _, ok := s.registry.Get(tool.SearchExtraToolsName); !ok {
		t.Fatal("SearchExtraTools should be registered when visible deferred tools remain")
	}
}

func TestAllHiddenDeferredToolsSkipsSearchTools(t *testing.T) {
	core := newNoopCoreTool("core_tool", "always loaded")
	alias := testHiddenTool{CoreTool: newNoopCoreTool("legacy_alias", "hidden compatibility alias"), hidden: true}

	s := NewSession(Options{
		Tools:         []tool.CoreTool{core, alias},
		DeferredTools: []string{"legacy_alias"},
	})
	defer s.Close()

	if len(s.deferredTools) != 0 {
		t.Fatalf("deferredTools = %v, want empty", s.deferredTools)
	}
	if _, ok := s.registry.Get(tool.SearchExtraToolsName); ok {
		t.Fatal("SearchExtraTools should not be registered when all deferred tools are hidden")
	}
}
