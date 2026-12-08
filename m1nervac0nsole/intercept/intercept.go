// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// User-visible intercept verdict and approval messages, shown in approval reasons,
// activity streams, and 409 responses. Model verdicts are prefixed "[Model]" so
// decision_source readers (db SQL LIKE/HasPrefix, UI) can classify them; rows
// already stored with the legacy "[\u6a21\u578b]" prefix are still recognized, never rewritten.
const (
	msgReviewContextIncomplete = "Review context is incomplete; human review is required: "
	msgModelApprovalFailed     = "Model approval failed; applying the failure policy: "
	msgModelOutputUnparsable   = "Unable to parse model output; applying the failure policy"
	msgToolApprovalRequestFmt  = "Approval requested for tool %s (#%d)"
	reasonWorkCanceled         = "Work was canceled"
	reasonWorkCanceledPreExec  = "Work was canceled before execution"
	reasonApprovalTimeout      = "Approval timed out; applying the timeout policy"
	reasonManualDeny           = "A person denied execution"
	reasonManualAllow          = "A person allowed execution"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

type toolAliasesKey struct{}

// WithToolAliases binds the immutable identities of aliases registered for this run.
func WithToolAliases(ctx context.Context, aliases map[string]string) context.Context {
	if len(aliases) == 0 {
		return ctx
	}
	return context.WithValue(ctx, toolAliasesKey{}, aliases)
}

// CanonicalToolName resolves registered aliases without changing trace identities.
func CanonicalToolName(ctx context.Context, requested string) string {
	aliases, _ := ctx.Value(toolAliasesKey{}).(map[string]string)
	if canonical, ok := aliases[requested]; ok {
		return canonical
	}
	return requested
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex and config digest pre-compiled
// (re is nil for string rules). bad marks a deny or ask rule whose pattern does
// not compile: it must block (and ask for a person's review) rather than
// silently stop enforcing.
type compiledRule struct {
	db.InterceptRule
	re           *regexp.Regexp
	bad          bool
	configDigest string
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Completer runs one one-shot model call for the closed-question judge and
// returns the raw reply plus the profile that served it. It is injected by the
// server layer so the intercept package stays free of any llm dependency.
type Completer func(ctx context.Context, profileID int64, system, user string) (reply string, usedProfileID int64, err error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	loaded       bool            // distinguishes "no rules" from "never loaded"
	lastGood     []compiledRule  // survives Invalidate, so a failed reload cannot disarm the gate
	enabledTools map[string]bool // nil means not loaded yet
	// lastGoodEnabled mirrors lastGood for the enabled-tool set. IsToolEnabled
	// returning false means "this tool never enters the rule path", i.e. every
	// deny rule is skipped for it, so a failed load must not answer false.
	lastGoodEnabled map[string]bool
	pending         *pendingManager
	reviewer        Reviewer  // nil = LLM fallback judge not wired
	completer       Completer // nil = closed-question judge not wired
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// SetCompleter installs the closed-question judge's model callback. Passing nil
// disables it: an enabled closed judge then answers ask, never allow.
func (i *Interceptor) SetCompleter(c Completer) {
	i.mu.Lock()
	i.completer = c
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	// memory_propose and the tool curator's two proposals and its install are
	// also in approvalRequiredTools below, which is what makes them ask; listing
	// them here only keeps the settings page's scope honest.
	"memory_propose", "toolbox_propose_template", "toolbox_propose_tool", "toolbox_install",
}

// approvalRequiredTools are the tools whose every call raises the operator
// approval card before it runs, regardless of intercept_enabled_tools and of
// what the rules or the fallback judge decide.
//
// Being in intercept_enabled_tools is not approval: that setting only decides
// whether a tool enters the rule/judge path, and a tool that matches no rule is
// allowed. That is how the curator's proposal was stored unseen - the default
// list contained memory_propose but no rule asked for it. What memory_propose
// writes is durable and promotable into a scope every task reads, so it is
// asked even when a rule or the judge would allow, and a deny rule still wins.
// The curator's read tools are deliberately absent: gating a search protects
// nothing and makes the curator unusable. The tool curator's two proposals
// (toolbox_propose_template, toolbox_propose_tool) are gated the same way: a
// saved template or custom tool is something agents can later run, so a person
// reads it first; its toolbox_list/read/validate tools are not gated.
// toolbox_install is gated because running a template's install script is a
// separate, privileged operation: approving the template must not install it.
// The platform writers are gated for the same reason as the curator's: what
// they write is what every later run loads. update_skill_file rewrites a skill
// body that workers and planners read by default, and create_custom_tool /
// update_custom_tool store a tool an agent can then call, so a person reads the
// write before it takes effect.
var approvalRequiredTools = map[string]bool{
	"memory_propose":           true,
	"toolbox_propose_template": true,
	"toolbox_propose_tool":     true,
	"toolbox_install":          true,
	"update_skill_file":        true,
	"create_custom_tool":       true,
	"update_custom_tool":       true,
}

// approvalRequiredAsk is the decision Match returns for an approvalRequiredTools
// call that no deny rule matched. It is an ordinary ask, so the guard turns it
// into HandleAsk and the pending record, conversation card, cancellation and
// decide endpoint behave exactly like a rule's ask; nothing is written unless a
// person approves. The wording names the tool being approved, so a toolbox
// proposal is never presented as a memory one; memory_propose keeps its
// original text.
func approvalRequiredAsk(tool string) Decision {
	rule := "tool curator proposal (" + tool + ")"
	msg := "The tool curator's " + tool + " call needs your approval before it is saved."
	switch tool {
	case "memory_propose":
		rule = "curator memory proposal"
		msg = "The curator's memory proposal needs your approval before it is stored."
	case "toolbox_install":
		rule = "tool curator install (" + tool + ")"
		msg = "The tool curator's " + tool + " call needs your approval before it runs the template's install script."
	case "update_skill_file", "create_custom_tool", "update_custom_tool":
		rule = "platform write (" + tool + ")"
		msg = "The agent's " + tool + " call needs your approval: it changes what later runs load."
	}
	return Decision{
		RuleName:       rule,
		Action:         "ask",
		Message:        msg,
		TimeoutEnabled: true,
		TimeoutSeconds: defaultJudgeAskTimeoutSecs,
		TimeoutAction:  "deny",
	}
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use. Rule packs are seeded here, disabled until the operator enables
// them, and re-seeding updates pack rows in place without touching operator rows.
func New(d *db.DB) *Interceptor {
	if err := d.SeedInterceptRulePacks(RulePacks); err != nil {
		log.Printf("[intercept] seed rule packs: %v", err)
	}
	return &Interceptor{db: d, pending: newPendingManager()}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.loaded = false
	i.enabledTools = nil
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				if r.Action != "deny" && r.Action != "ask" {
					continue // an allow rule with a bad pattern allows nothing
				}
				// A deny or ask rule that cannot be evaluated must not fail open.
				cr.bad, cr.Action = true, "deny"
				cr.Message = "intercept rule [" + r.Name + "] has a pattern that does not compile; calls are blocked until the rule is fixed or disabled"
			} else {
				cr.re = re
			}
		}
		configJSON, _ := json.Marshal(cr.InterceptRule)
		cr.configDigest = digestInput(configJSON)
		out = append(out, cr)
	}
	i.cached = out
	i.lastGood = out
	i.loaded = true

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, _ := i.db.GetSetting("intercept_enabled_tools")
	if !ok {
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
	} else {
		var names []string
		if json.Unmarshal([]byte(val), &names) != nil {
			i.enabledTools = map[string]bool{}
		} else {
			m := make(map[string]bool, len(names))
			for _, n := range names {
				m[n] = true
			}
			i.enabledTools = m
		}
	}
	i.lastGoodEnabled = i.enabledTools
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.loaded {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.loaded {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		// The rule source is unreachable. Falling back to nil here would report
		// "no decision" and the guard reads that as allow, so a database blip
		// would silently disarm every deny rule. Keep enforcing the last set that
		// loaded successfully instead; the error is still reported when there is
		// nothing to fall back to.
		if i.lastGood != nil {
			return i.lastGood, nil
		}
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules().
func (i *Interceptor) IsToolEnabled(name string) bool {
	// An approval-required tool must enter the decision path even when the
	// saved setting omits it; otherwise the setting is an off switch for a
	// guarantee the UI promises.
	if approvalRequiredTools[name] {
		return true
	}
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			// The rule source is unreachable. A false answer here means the tool
			// skips every deny rule, so this must fail closed the way rules()
			// already does: keep enforcing the last set that loaded, and treat
			// an unknown tool as enabled (the rules themselves still decide).
			if i.lastGoodEnabled != nil {
				return i.lastGoodEnabled[name]
			}
			return true
		}
	}
	return i.enabledTools[name]
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned. Approval-required tools are
// always reported: they are intercepted whatever the saved list says, so a scope
// that omitted them would describe a gate that is not the one in force.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	var out []string
	if !ok {
		out = make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
	} else if err := json.Unmarshal([]byte(val), &out); err != nil {
		out = []string{}
	}
	have := make(map[string]bool, len(out))
	for _, n := range out {
		have[n] = true
	}
	for n := range approvalRequiredTools {
		if !have[n] {
			out = append(out, n)
		}
	}
	return out, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
	settingJudgeMode             = "llm_judge_mode"
)

// Judge modes: closed asks the code-owned questions and decides in code;
// freeform is the original allow/ask/deny prompt.
const (
	JudgeModeClosed   = "closed"
	JudgeModeFreeform = "freeform"
)

// Judge default values. A judge that fails never allows by default: an invalid
// reply or a failed call goes to a human.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "ask"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	Mode              string `json:"mode"`       // closed|freeform
	ProfileID         int64  `json:"profile_id"` // 0 = follow active/default
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow|deny
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh via a single settings query on each fallback
// judgement — freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	settings := i.loadJudgeSettings()
	return judgeConfigFromSettings(settings)
}

func (i *Interceptor) loadJudgeSettings() map[string]string {
	out := make(map[string]string, 8)
	if i.db == nil {
		return out
	}
	rows, err := i.db.Query(`SELECT key, value FROM settings WHERE key LIKE 'llm\_judge\_%' ESCAPE '\'`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			out[k] = v
		}
	}
	return out
}

func judgeConfigFromSettings(settings map[string]string) JudgeConfig {
	enabled := settings[settingJudgeEnabled]
	c := JudgeConfig{
		Enabled:           enabled == "true" || enabled == "1",
		Mode:              judgeModeFrom(settings),
		ProfileID:         int64(settingIntFrom(settings, settingJudgeProfileID, 0)),
		TimeoutSeconds:    settingIntFrom(settings, settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        settingChoiceFrom(settings, settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds: settingIntFrom(settings, settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:  settingChoiceFrom(settings, settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok := settings[settingJudgePrompt]; ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

// judgeModeFrom resolves the judge mode. A stored closed|freeform wins. Without one,
// an install that already configured the judge keeps the behavior it had
// (freeform); an untouched install gets the new default, closed.
func judgeModeFrom(settings map[string]string) string {
	if v, ok := settings[settingJudgeMode]; ok {
		v = strings.TrimSpace(v)
		if v == JudgeModeClosed || v == JudgeModeFreeform {
			return v
		}
	}
	for _, key := range []string{
		settingJudgeEnabled, settingJudgeProfileID, settingJudgePrompt, settingJudgeTimeoutSecs,
		settingJudgeFailAction, settingJudgeAskTimeoutSecs, settingJudgeAskTimeoutAction,
	} {
		if _, ok := settings[key]; ok {
			return JudgeModeFreeform
		}
	}
	return JudgeModeClosed
}

func settingIntFrom(settings map[string]string, key string, def int) int {
	v, ok := settings[key]
	if !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func settingChoiceFrom(settings map[string]string, key, def string, allowed ...string) string {
	v, ok := settings[key]
	if !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	// An absent or unknown mode keeps the resolved value instead of clearing the
	// setting: an old client sends no mode and must not flip the operator's mode.
	// Resolved before any write, which would make this look like a configured install.
	mode := c.Mode
	if mode != JudgeModeClosed && mode != JudgeModeFreeform {
		mode = judgeModeFrom(i.loadJudgeSettings())
	}
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeMode, mode); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow). In closed mode (the default) the decision
// is code-owned and every failure is ask (see judgeClosed). In freeform mode a
// model error or an unparseable reply falls back to the configured FailAction.
// Ask verdicts carry the human-approval timeout so the existing HandleAsk
// consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	if i == nil || i.db == nil || !i.db.GetBool(settingJudgeEnabled, false) {
		return Decision{}, false
	}
	cfg := i.judgeConfig()
	i.mu.RLock()
	rv, cp := i.reviewer, i.completer
	i.mu.RUnlock()
	return judgeWith(ctx, cfg, rv, cp, tool, arguments)
}

// judgeWith is Judge on a resolved configuration, without the database.
func judgeWith(ctx context.Context, cfg JudgeConfig, rv Reviewer, cp Completer, tool string, arguments json.RawMessage) (Decision, bool) {
	closed := cfg.Mode != JudgeModeFreeform
	// Closed mode without a completer is not "off": judgeClosed answers ask.
	if !cfg.Enabled || (!closed && rv == nil) {
		return Decision{}, false
	}

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	// Closed mode checks the argument cap before building its own input.
	var input ReviewInput
	var contextErr error
	if !closed {
		input, contextErr = BuildReviewInput(cctx, tool, arguments)
	}
	policy := cfg.Prompt // closed mode: the stored prompt is the operator policy (data)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	switch {
	case closed:
		// Never returns an error and always answers allow, ask or deny: every
		// failure is ask.
		out, modelInput = judgeClosed(cctx, cp, cfg.ProfileID, policy, tool, arguments)
	case contextErr != nil:
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: msgReviewContextIncomplete + contextErr.Error()}
	default:
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err != nil {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: msgModelApprovalFailed + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: msgModelOutputUnparsable}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[Model] " + out.Action
	} else if !strings.HasPrefix(out.Message, "[Model]") && !strings.HasPrefix(out.Message, "[\u6a21\u578b]") {
		out.Message = "[Model] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches. A tool in approvalRequiredTools is
// reported as ask when no rule matches or when the matching rule would allow;
// its deny rules keep working.
//
// A pack allow never outranks a deny or ask rule: a matching pack allow is
// held while the remaining rules are checked, so any deny/ask rule wins even
// when its priority is lower. Only when nothing denies or asks does the pack
// allow apply.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		return Decision{
			Action:  "deny",
			Message: "the approval gate cannot read its rules (" + err.Error() + "); refusing to run tools unchecked",
		}, true
	}
	var packAllow *Decision
	var scratch matchScratch
	for _, r := range rules {
		if !ruleMatchesWithScratch(r, toolName, input, &scratch) {
			continue
		}
		msg := r.Message
		if msg == "" {
			msg = defaultMessage(r.Action, r.Name)
		}
		digest := r.configDigest
		if digest == "" {
			configJSON, _ := json.Marshal(r.InterceptRule)
			digest = digestInput(configJSON)
		}
		dec := Decision{
			RuleName: r.Name, ConfigDigest: digest,
			Action:         r.Action,
			Message:        msg,
			RuleID:         r.ID,
			TimeoutEnabled: r.TimeoutEnabled,
			TimeoutSeconds: r.TimeoutSeconds,
			TimeoutAction:  r.TimeoutAction,
		}
		if r.Pack != "" && dec.Action == "allow" {
			if packAllow == nil {
				held := dec
				packAllow = &held
			}
			continue
		}
		// An approval-required tool can be denied by a rule, and an ask rule's
		// own card is kept, but an allow rule must not skip the person: keep the
		// rule's identity for the audit and still ask.
		if approvalRequiredTools[toolName] && dec.Action == "allow" {
			ask := approvalRequiredAsk(toolName)
			ask.RuleID, ask.RuleName, ask.ConfigDigest = dec.RuleID, dec.RuleName, dec.ConfigDigest
			return ask, true
		}
		return dec, true
	}
	if packAllow != nil {
		if approvalRequiredTools[toolName] {
			ask := approvalRequiredAsk(toolName)
			ask.RuleID, ask.RuleName, ask.ConfigDigest = packAllow.RuleID, packAllow.RuleName, packAllow.ConfigDigest
			return ask, true
		}
		return *packAllow, true
	}
	// No deny/allow/ask rule claimed the call. A deny above already won; here the
	// approval-required tool still asks, so no rule set can silently allow it.
	if approvalRequiredTools[toolName] {
		return approvalRequiredAsk(toolName), true
	}
	return Decision{}, false
}

type matchScratch struct {
	inputStr      string
	hasInputStr   bool
	decodedLeaves []string
	hasLeaves     bool
	bashDecoded   string
	bashState     bashDecodeState
	hasBash       bool
}

func (s *matchScratch) rawText(input []byte) string {
	if !s.hasInputStr {
		s.inputStr = string(input)
		s.hasInputStr = true
	}
	return s.inputStr
}

func (s *matchScratch) leaves(input []byte) []string {
	if !s.hasLeaves {
		s.decodedLeaves = decodedInputText(input)
		s.hasLeaves = true
	}
	return s.decodedLeaves
}

func (s *matchScratch) bash(toolName string, input []byte) (string, bashDecodeState) {
	if !s.hasBash {
		s.bashDecoded, s.bashState = bashDecodedInput(toolName, input)
		s.hasBash = true
	}
	return s.bashDecoded, s.bashState
}

func ruleMatches(r compiledRule, toolName string, input []byte) bool {
	var scratch matchScratch
	return ruleMatchesWithScratch(r, toolName, input, &scratch)
}

func ruleMatchesWithScratch(r compiledRule, toolName string, input []byte, scratch *matchScratch) bool {
	if r.bad {
		return true
	}
	switch r.MatchTarget {
	case "tool_name":
		return r.matchesText(toolName)
	case "tool_input":
		// The tool decodes its arguments before acting on them, so a rule that
		// only inspected the encoded bytes could be walked past with a JSON
		// escape: `{"command":"\u0072m -rf /"}` decodes to `rm -rf /` and runs
		// while no deny rule matches. Match the raw envelope and every decoded
		// string leaf.
		if r.matchesText(scratch.rawText(input)) {
			return true
		}
		// A pack allow is matched against the call as written only: decoding a
		// parameter value could let it carry another tool's id (for example a
		// nuclei param containing "tool":"dig") and silently widen the allow.
		if r.Pack != "" && r.Action == "allow" {
			return false
		}
		for _, leaf := range scratch.leaves(input) {
			if r.matchesText(leaf) {
				return true
			}
		}
		// Bash runs a command only after it removes quotes and backslashes and
		// decodes $'...', so r\m -rf runs rm -rf. A deny or ask rule also meets
		// the command decoded that way; an allow rule meets the text as written
		// only, so decoding never widens what it allows. A Bash command the
		// shell parser rejects counts as a match: nobody decoded it, so the rule
		// cannot be shown not to apply.
		if r.Action != "deny" && r.Action != "ask" {
			return false
		}
		decoded, state := scratch.bash(toolName, input)
		switch state {
		case bashDecoded:
			return r.matchesText(decoded)
		case bashUnparsable:
			return true
		}
		return false
	default:
		return false
	}
}

// matchesText applies the rule's matcher to one candidate string.
func (r compiledRule) matchesText(subject string) bool {
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

// decodedInputText returns every string value in a tool call's JSON arguments,
// decoded. Input that is not valid JSON yields nothing (the raw match above
// still applies), so this can only widen what a rule sees, never narrow it.
func decodedInputText(input []byte) []string {
	var v any
	if err := json.Unmarshal(input, &v); err != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(node any) {
		switch t := node.(type) {
		case string:
			out = append(out, t)
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "This tool cannot be executed under intercept rule [" + name + "]"
	case "ask":
		return "User approval is required under intercept rule [" + name + "]. Please wait."
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf(msgToolApprovalRequestFmt, toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveInterceptBy(pendingID, "denied", "deny", reasonWorkCanceled, db.DecidedBySystem)
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", reasonWorkCanceledPreExec, false)
			return false
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveInterceptBy(pendingID, "timeout", action, reasonApprovalTimeout, db.DecidedBySystem)
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveInterceptBy(pendingID, "denied", "deny", reasonWorkCanceled, db.DecidedBySystem)
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", reasonWorkCanceledPreExec, false)
		return false
	}
}

var ErrAlreadyDecided = errors.New("This approval was already resolved or does not exist. Refresh the record")

// Decide resolves a pending request as a human action without an attributed
// subject. New callers use DecideAs to record human:<user>.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	return i.DecideAs(pendingID, allowed, db.DecidedByHuman)
}

// DecideAs resolves a pending request and records who settled it.
func (i *Interceptor) DecideAs(pendingID int64, allowed bool, decidedBy string) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", reasonManualDeny
	if allowed {
		action, reason = "allow", reasonManualAllow
	}
	resolved, err := i.db.ResolveInterceptBy(pendingID, status, action, reason, decidedBy)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
