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
		var packEnabled bool
		if err := d.QueryRow(`SELECT COALESCE(bool_or(enabled), false) FROM intercept_rules WHERE pack=$1`,
			p.Name).Scan(&packEnabled); err != nil {
			return fmt.Errorf("rule pack %s: %w", p.Name, err)
		}
		for _, r := range p.Rules {
			var exists bool
			if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM intercept_rules WHERE pack=$1 AND name=$2)`,
				p.Name, r.Name).Scan(&exists); err != nil {
				return fmt.Errorf("rule pack %s/%s: %w", p.Name, r.Name, err)
			}
			if exists {
				if _, err := d.Exec(`
UPDATE intercept_rules
   SET priority=$3, match_target=$4, match_type=$5, pattern=$6, action=$7, message=$8
 WHERE pack=$1 AND name=$2`,
					p.Name, r.Name, r.Priority, r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message); err != nil {
					return fmt.Errorf("update rule pack %s/%s: %w", p.Name, r.Name, err)
				}
				continue
			}
			if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, pack, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, false, 60, 'deny')`,
				r.Name, packEnabled, r.Priority, r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message, p.Name); err != nil {
				return fmt.Errorf("insert rule pack %s/%s: %w", p.Name, r.Name, err)
			}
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
