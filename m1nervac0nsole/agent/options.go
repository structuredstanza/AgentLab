package agent

import (
	"path/filepath"
	"time"

	"github.com/structuredstanza/norma/agentcore"
	"github.com/structuredstanza/norma/harness"
	"github.com/structuredstanza/norma/llm"
	"github.com/structuredstanza/norma/permission"
	actool "github.com/structuredstanza/norma/tool"
	"github.com/structuredstanza/norma/transcript"
)

// defaultMaxToolOutputChars caps large tool outputs fed back into the model
// context (full output still spills to cmd-output/ on disk). Bounding this at
// 8000 chars prevents multi-hundred-KB tool outputs from being re-sent every
// turn across long worker, planner, mainagent, and chat runs.
const defaultMaxToolOutputChars = 8000

type baseAgentSpec struct {
	Provider        llm.Provider
	SystemPrompt    []string
	DynamicBoundary int
	Tools           []actool.CoreTool
	Deferred        DeferredInfo
	Proxy           string
	ProxyCACert     string
	WebSearch       WebSearchOpts
	WorkingDir      string
	ToolOutputDir   string
	MaxTurns        int
	MaxDuration     time.Duration
	Window          int
	Todos           *actool.TodoStore
	Settlement      *harness.Settlement
	Hooks           harness.HookRunner
	Transcript      *transcript.Store
	SessionID       string
	NonStreaming    bool
	MaxTokens       int
	NoaEnabled      func() bool
	NoaArchiveRoot  string
	NoaSessionID    string
}

func baseAgentOptions(spec baseAgentSpec) agentcore.Options {
	toolOutDir := spec.ToolOutputDir
	if toolOutDir == "" && spec.WorkingDir != "" {
		toolOutDir = cmdOutDir(spec.WorkingDir)
	}
	opts := agentcore.Options{
		Provider:                spec.Provider,
		SystemPrompt:            spec.SystemPrompt,
		DynamicBoundary:         spec.DynamicBoundary,
		Tools:                   spec.Tools,
		DeferredTools:           spec.Deferred.Deferred,
		UnlockSet:               spec.Deferred.Unlock,
		PermissionMode:          permission.ModeBypass,
		EnableWebFetch:          true,
		WebFetchProxy:           spec.Proxy,
		WebFetchCACert:          spec.ProxyCACert,
		EnableWebSearch:         spec.WebSearch.Enabled,
		WebSearchBackend:        spec.WebSearch.Backend,
		BraveSearchAPIKey:       spec.WebSearch.BraveKey,
		TavilySearchAPIKey:      spec.WebSearch.TavilyKey,
		DeepSeekSearchBaseURL:   spec.WebSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:    spec.WebSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:     spec.WebSearch.DeepSeekModel,
		WebSearchProxy:          spec.WebSearch.Proxy,
		BashEnv:                 ProxyEnv(spec.Proxy, spec.ProxyCACert),
		WorkingDir:              spec.WorkingDir,
		ToolOutputDir:           toolOutDir,
		MaxToolOutputChars:      defaultMaxToolOutputChars,
		MaxTurns:                spec.MaxTurns,
		MaxDuration:             spec.MaxDuration,
		Compaction:              compactionConfig(spec.Window),
		Todos:                   spec.Todos,
		Settlement:              spec.Settlement,
		NonStreaming:            spec.NonStreaming,
		MaxTokens:               spec.MaxTokens,
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
	}
	if spec.Hooks != nil {
		opts.Hooks = spec.Hooks
	}
	if spec.Transcript != nil {
		opts.Transcript = spec.Transcript
		opts.SessionID = spec.SessionID
	}
	if spec.NoaSessionID != "" {
		enableNoa(&opts, spec.NoaEnabled, spec.NoaArchiveRoot, spec.NoaSessionID, noaWarn(spec.NoaSessionID))
	}
	return opts
}

func chatToolOutputDir(sessionWorkDir string) string {
	return filepath.Join(sessionWorkDir, "cmd-output")
}
