package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// automationSetting is one operator toggle for the deterministic automations.
// Each is read per run by the code that owns it; this table only exposes them
// through GET/PUT /api/settings with the same default the reader assumes.
type automationSetting struct {
	key      string
	kind     string // "bool" | "int" | "enum"
	def      string
	enum     []string
	min, max int
}

var automationSettings = []automationSetting{
	{key: settingToolResultsAutoPersist, kind: "bool", def: "true"},
	{key: settingReconChainEnabled, kind: "bool", def: "false"},
	{key: settingIntentDedupMode, kind: "enum", def: "soft", enum: []string{"off", "soft"}},
	{key: settingScopeAutoIncludeSubdomains, kind: "bool", def: "false"},
	{key: settingToolRateDefaultInject, kind: "bool", def: "true"},
	{key: settingPlannerStallRounds, kind: "int", def: "2", min: 0, max: 50},
	{key: settingIdleWatchdogHeartbeats, kind: "int", def: "3", min: 0, max: 50},
	{key: db.SettingChurnInterceptThreshold, kind: "int", def: "0", min: 0, max: 100},
	{key: settingReportAutoGenerate, kind: "bool", def: "true"},
	{key: settingKnowledgeAutoPromoteUses, kind: "int", def: "0", min: 0, max: 1000},
	{key: settingPlanAutoApply, kind: "bool", def: "false"},
	{key: settingNoiseProfile, kind: "enum", def: "off", enum: []string{"off", "polite", "stealth"}},
	{key: "budget_enforce", kind: "bool", def: "false"},
	{key: "budget_task_tokens", kind: "int", def: "0", min: 0, max: 100000000},
	{key: "budget_task_turns", kind: "int", def: "0", min: 0, max: 100000},
	{key: "budget_intent_tokens", kind: "int", def: "0", min: 0, max: 100000000},
	{key: "budget_intent_turns", kind: "int", def: "0", min: 0, max: 10000},
	{key: "tool_rag", kind: "bool", def: "false"},
	{key: "tool_rag_top_k", kind: "int", def: "12", min: 1, max: 64},
	{key: agent.SettingUntrustedBoundary, kind: "bool", def: "true"},
	{key: "intent_priority_mode", kind: "enum", def: "model", enum: []string{"model", "derived"}},
	{key: "stagnation_close_repeats", kind: "int", def: "0", min: 0, max: 100},
	{key: "auto_resume_probe", kind: "bool", def: "false"},
}

// automationSettingsPayload renders every automation toggle with its effective value.
func automationSettingsPayload(pg *db.DB) map[string]any {
	out := make(map[string]any, len(automationSettings))
	for _, s := range automationSettings {
		v, ok, err := pg.GetSetting(s.key)
		if err != nil || !ok || strings.TrimSpace(v) == "" {
			v = s.def
		}
		out[s.key] = s.render(strings.TrimSpace(v))
	}
	return out
}

func (s automationSetting) render(v string) any {
	switch s.kind {
	case "bool":
		b, err := strconv.ParseBool(v)
		if err != nil {
			b, _ = strconv.ParseBool(s.def)
		}
		return b
	case "int":
		n, err := strconv.Atoi(v)
		if err != nil {
			n, _ = strconv.Atoi(s.def)
		}
		return n
	}
	return strings.ToLower(v)
}

// parse validates one PUT value and returns its stored string form.
func (s automationSetting) parse(raw json.RawMessage) (string, error) {
	switch s.kind {
	case "bool":
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return "", fmt.Errorf("%s must be a boolean", s.key)
		}
		return strconv.FormatBool(b), nil
	case "int":
		var n int
		if err := json.Unmarshal(raw, &n); err != nil || n < s.min || n > s.max {
			return "", fmt.Errorf("%s must be an integer %d-%d", s.key, s.min, s.max)
		}
		return strconv.Itoa(n), nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err == nil {
		v = strings.ToLower(strings.TrimSpace(v))
		for _, e := range s.enum {
			if v == e {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("%s must be one of %s", s.key, strings.Join(s.enum, ", "))
}

// applyAutomationSettings validates every automation key present in a PUT body
// before writing any of them, so a bad value leaves all toggles unchanged.
func applyAutomationSettings(pg *db.DB, body map[string]json.RawMessage) (badRequest bool, err error) {
	writes := map[string]string{}
	for _, s := range automationSettings {
		raw, ok := body[s.key]
		if !ok {
			continue
		}
		v, perr := s.parse(raw)
		if perr != nil {
			return true, perr
		}
		writes[s.key] = v
	}
	for k, v := range writes {
		if err := pg.SetSetting(k, v); err != nil {
			return false, err
		}
	}
	return false, nil
}
