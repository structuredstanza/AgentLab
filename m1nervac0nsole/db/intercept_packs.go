package db

import "fmt"

// InterceptRulePack is one code-defined pack of intercept rules plus the rows
// currently stored for it. Tools lists the manifest/tool ids the pack allows,
// so the UI can show the exact scope without re-deriving it from regexes.
type InterceptRulePack struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Tools       []string        `json:"tools"`
	Enabled     bool            `json:"enabled"`
	Rules       []InterceptRule `json:"rules"`
}

// SeedInterceptRulePacks writes each pack's rule rows in place: a row that
// already exists for (pack, name) has its definition updated and keeps its
// enabled state; a missing row is inserted, disabled until the pack is enabled.
// Rows outside the packs are never touched.
func (d *DB) SeedInterceptRulePacks(packs []InterceptRulePack) error {
	for _, p := range packs {
		if len(p.Rules) == 0 {
			continue
		}
		names := make([]string, len(p.Rules))
		priorities := make([]int32, len(p.Rules))
		targets := make([]string, len(p.Rules))
		types := make([]string, len(p.Rules))
		patterns := make([]string, len(p.Rules))
		actions := make([]string, len(p.Rules))
		messages := make([]string, len(p.Rules))
		for i, r := range p.Rules {
			names[i] = r.Name
			priorities[i] = int32(r.Priority)
			targets[i] = r.MatchTarget
			types[i] = r.MatchType
			patterns[i] = r.Pattern
			actions[i] = r.Action
			messages[i] = r.Message
		}
		if _, err := d.Exec(`
WITH cur AS (
	SELECT COALESCE(bool_or(enabled), false) AS pack_enabled
	FROM intercept_rules WHERE pack=$1
)
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, pack, timeout_enabled, timeout_seconds, timeout_action)
SELECT u.name, cur.pack_enabled, u.priority, u.match_target, u.match_type, u.pattern, u.action, u.message, $1, false, 60, 'deny'
FROM cur, unnest($2::text[], $3::int[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])
	AS u(name, priority, match_target, match_type, pattern, action, message)
ON CONFLICT (pack, name) WHERE pack <> '' DO UPDATE SET
	priority=EXCLUDED.priority,
	match_target=EXCLUDED.match_target,
	match_type=EXCLUDED.match_type,
	pattern=EXCLUDED.pattern,
	action=EXCLUDED.action,
	message=EXCLUDED.message`,
			p.Name, names, priorities, targets, types, patterns, actions, messages); err != nil {
			return fmt.Errorf("seed rule pack %s: %w", p.Name, err)
		}
	}
	return nil
}

// ListInterceptRulePacks returns the given packs with their stored rules, in
// the order the packs and rules are defined. A pack is enabled when any of its
// rows is enabled (the pack API toggles them together).
func (d *DB) ListInterceptRulePacks(packs []InterceptRulePack) ([]InterceptRulePack, error) {
	rows, err := d.Query(`SELECT ` + interceptRuleCols + ` FROM intercept_rules WHERE pack <> '' ORDER BY pack, priority DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byPack := map[string][]InterceptRule{}
	enabled := map[string]bool{}
	for rows.Next() {
		r, err := scanInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		byPack[r.Pack] = append(byPack[r.Pack], r)
		if r.Enabled {
			enabled[r.Pack] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]InterceptRulePack, 0, len(packs))
	for _, p := range packs {
		rules := byPack[p.Name]
		if rules == nil {
			rules = []InterceptRule{}
		}
		out = append(out, InterceptRulePack{
			Name:        p.Name,
			Description: p.Description,
			Tools:       p.Tools,
			Enabled:     enabled[p.Name],
			Rules:       rules,
		})
	}
	return out, nil
}

// SetInterceptRulePackEnabled enables or disables every row of one pack and
// returns how many rows changed. Operator rules (pack='') are never touched.
func (d *DB) SetInterceptRulePackEnabled(pack string, enabled bool) (int64, error) {
	res, err := d.Exec(`UPDATE intercept_rules SET enabled=$2 WHERE pack=$1`, pack, enabled)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
