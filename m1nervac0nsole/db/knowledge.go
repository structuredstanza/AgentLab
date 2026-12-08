package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The knowledge base is durable operational memory: reusable techniques,
// tools, opsec rules, indicators and playbooks. It follows the lesson library
// (db/lessons.go) in spirit - evidence-shaped, owner-approved, data never
// instructions - and adds the one thing lessons do not have: cross-task
// visibility with an explicit promotion step, so a candidate written during
// one engagement can never leak into another.
//
// Retrieval is Postgres full-text search (english config, websearch_to_tsquery,
// ts_rank_cd), not pgvector.
// shortcut: keyword recall only, no semantic search; upgrade to pgvector when
// an embedding provider is configured.
//
// Scope 'environment' is knowledge about the platform the agents themselves run
// on - proxy behaviour, network shape, sandbox edges - true for every task on
// this installation and independent of any target. An environment entry SHOULD
// carry a tag "env:<name>" naming the deployment (for example "env:prod-egress")
// so two installations can be told apart by tag; the tag is ordinary metadata
// and is not enforced.

const (
	// MaxKnowledgePerTask bounds machine-written knowledge per task. Sized for
	// large engagements: the longest recorded run demanded 61 entries before it
	// was stopped, so a bound of 100 keeps roughly double the observed peak.
	MaxKnowledgePerTask = 100
	// MaxReflectionsPerTask bounds the reflection pool per task.
	MaxReflectionsPerTask = 300

	knowledgeTitleMax = 120
	knowledgeBodyMax  = 2000
	reflectionSumMax  = 240
	reflectionDetMax  = 1000
)

var (
	// ErrMemoryCapReached means the per-task memory cap is full. Callers
	// surface it; the write is never silently dropped.
	ErrMemoryCapReached = errors.New("memory cap reached for this task")
	// ErrMemoryInvalid marks a rejected entry: bad scope/kind/status, an
	// agent trying to write outside its task, or adopting a task entry.
	ErrMemoryInvalid = errors.New("invalid memory entry")
	// ErrMemoryNotFound means the id is unknown OR not visible to this task.
	// The two are deliberately indistinguishable, so a probe cannot enumerate
	// another engagement's ids.
	ErrMemoryNotFound = errors.New("memory item not found")
)

// KnowledgeEntry is one knowledge base row.
type KnowledgeEntry struct {
	ID           int64    `json:"id"`
	Scope        string   `json:"scope"` // global | environment | company | task
	CompanyID    int64    `json:"company_id,omitempty"`
	TaskID       int64    `json:"task_id,omitempty"`
	Kind         string   `json:"kind"`
	Title        string   `json:"title"`
	Body         string   `json:"body"`
	Tags         []string `json:"tags"`
	Status       string   `json:"status"` // candidate | adopted | retired
	Source       string   `json:"source"` // operator | agent | reflection
	OriginTaskID int64    `json:"origin_task_id,omitempty"`
	// OriginIntentID is the intent whose worker wrote the entry, 0 for a
	// planner/main-agent/operator write. It links knowledge to the exploration
	// graph without an FK, so memory can order by shared assets and the review
	// queue can show what the intent yielded.
	OriginIntentID int64     `json:"origin_intent_id"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	// Disputed marks an adopted entry that at least two independent tasks
	// judged wrong. It is a review flag only: the entry keeps rendering.
	Disputed bool `json:"disputed"`
}

// KnowledgeInput is one write. Agent callers pass Scope=task and Status=""
// (candidate); the store rejects anything wider for machine sources.
type KnowledgeInput struct {
	Scope          string
	CompanyID      int64
	TaskID         int64
	Kind           string
	Title          string
	Body           string
	Tags           []string
	Source         string
	OriginTaskID   int64
	OriginIntentID int64
	Status         string
}

// KnowledgeHit is a search result with its full-text rank.
type KnowledgeHit struct {
	KnowledgeEntry
	Rank float64 `json:"rank"`
}

// KnowledgeFilter selects entries for the operator list. TaskID, when set,
// narrows to what that task may see (the same visibility rule as search);
// the other fields are plain equality filters. Sort/Order are whitelisted by
// listKnowledge. Ranked orders a text query by relevance instead of Sort.
type KnowledgeFilter struct {
	Scope         string
	Kind          string
	Status        string
	Source        string
	Tag           string
	Query         string
	TaskID        int64
	OriginTaskID  int64
	CompanyID     int64
	CreatedAfter  time.Time
	CreatedBefore time.Time
	Sort          string // created | updated | title
	Order         string // asc | desc
	Ranked        bool
	Limit         int
	Offset        int
	// Unused narrows to adopted entries nothing ever retrieved (no
	// knowledge_usage row): the review queue's "never used" filter.
	Unused bool
	// Disputed, when set, filters on the advisory verdict flag.
	Disputed *bool
}

// KnowledgePatch is a partial update; nil fields stay unchanged.
type KnowledgePatch struct {
	Title  *string
	Body   *string
	Kind   *string
	Status *string
	Tags   *[]string
}

var (
	knowledgeKindSet = map[string]bool{
		"technique": true, "tool": true, "opsec": true,
		"indicator": true, "playbook": true, "lead": true, "note": true,
	}
	knowledgeStatusSet = map[string]bool{"candidate": true, "adopted": true, "retired": true}
	knowledgeSourceSet = map[string]bool{"operator": true, "agent": true, "reflection": true}
	reflectionKindSet  = map[string]bool{
		"opsec": true, "noise": true, "lookfor": true, "learning": true, "mistake": true,
	}
	reflectionSourceSet = map[string]bool{"engine": true, "worker": true, "planner": true}
)

// memoryLine flattens s onto one line and caps it by runes.
func memoryLine(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateRunes(s, limit)
}

// memoryBody trims s and caps it by runes, keeping line breaks: the render
// path flattens, storage keeps the operator's formatting.
func memoryBody(s string, limit int) string {
	return truncateRunes(strings.TrimSpace(s), limit)
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit])
}

// memoryScrub applies ScrubSecrets to every string of a write and returns the
// total redaction count.
func memoryScrub(fields ...*string) int {
	n := 0
	for _, f := range fields {
		var c int
		*f, c = ScrubSecrets(*f)
		n += c
	}
	return n
}

func memoryScrubTags(tags []string) ([]string, int) {
	n := 0
	for i := range tags {
		var c int
		tags[i], c = ScrubSecrets(tags[i])
		n += c
	}
	return tags, n
}

// memoryGeneralise applies the no-origin generalisation to strings that will
// live outside their task: every IP literal and email becomes a placeholder.
func memoryGeneralise(fields ...*string) int {
	n := 0
	for _, f := range fields {
		var c int
		*f, c = ScrubTargetIdentifiers(*f, nil)
		n += c
	}
	return n
}

func memoryGeneraliseTags(tags []string) ([]string, int) {
	n := 0
	for i := range tags {
		var c int
		tags[i], c = ScrubTargetIdentifiers(tags[i], nil)
		n += c
	}
	return tags, n
}

// Tag bounds: a tag is a short label, not a place to store text.
const (
	memoryMaxTags     = 10
	memoryMaxTagRunes = 40
)

// memoryTags normalises a tag slice: trimmed, rune-capped, non-empty,
// de-duplicated, and limited to memoryMaxTags entries.
func memoryTags(tags []string) []string {
	out := make([]string, 0, len(tags))
	seen := map[string]bool{}
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if r := []rune(t); len(r) > memoryMaxTagRunes {
			t = strings.TrimSpace(string(r[:memoryMaxTagRunes]))
		}
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		out = append(out, t)
		if len(out) == memoryMaxTags {
			break
		}
	}
	return out
}

const knowledgeColumns = `id, scope, COALESCE(company_id,0), COALESCE(task_id,0), kind, title, body,
	COALESCE(array_to_json(tags)::text,'[]'), status, source, COALESCE(origin_task_id,0),
	COALESCE(origin_intent_id,0), created_at, updated_at, COALESCE(disputed,false)`

// scanKnowledge scans the knowledgeColumns list plus any extra destinations.
func scanKnowledge(sc interface{ Scan(dest ...any) error }, extra ...any) (KnowledgeEntry, error) {
	var e KnowledgeEntry
	var tags []byte
	dest := []any{&e.ID, &e.Scope, &e.CompanyID, &e.TaskID, &e.Kind, &e.Title, &e.Body,
		&tags, &e.Status, &e.Source, &e.OriginTaskID, &e.OriginIntentID, &e.CreatedAt, &e.UpdatedAt,
		&e.Disputed}
	dest = append(dest, extra...)
	if err := sc.Scan(dest...); err != nil {
		return e, err
	}
	if err := json.Unmarshal(tags, &e.Tags); err != nil {
		return e, fmt.Errorf("knowledge tags: %w", err)
	}
	if e.Tags == nil {
		e.Tags = []string{}
	}
	return e, nil
}

// AddKnowledge writes one entry, scrubbing secrets and enforcing the scope
// rules and the per-task cap. A machine source (agent, reflection) can only
// write a task-scoped candidate: anything wider is ErrMemoryInvalid, because
// promotion is the only way out of a task. A machine write is also generalised
// with the task's own identifiers, so it reads as a rule for the next target
// rather than a report about this one. Re-writing the same title inside a task
// updates that entry instead of creating a second one, unless the existing row
// is the operator's: a machine write never overwrites an operator body.
func (d *DB) AddKnowledge(ctx context.Context, in KnowledgeInput) (KnowledgeEntry, int, error) {
	in, redactions, err := d.prepareKnowledge(ctx, in)
	if err != nil {
		return KnowledgeEntry{}, 0, err
	}
	machine := in.Source != "operator"
	if machine {
		// shortcut: the cap is advisory under concurrency (check-then-insert);
		// per-task volume is low and one extra row is harmless.
		// An idempotent re-write of an existing title refreshes it and must not
		// consume a cap slot: only genuinely new entries are bounded.
		var existing bool
		if err := d.QueryRowContext(ctx, `
SELECT EXISTS(SELECT 1 FROM knowledge_entries
WHERE scope='task' AND task_id=$1 AND lower(title)=lower($2))`, in.TaskID, in.Title).Scan(&existing); err != nil {
			return KnowledgeEntry{}, 0, fmt.Errorf("count knowledge: %w", err)
		}
		if !existing {
			var count int
			if err := d.QueryRowContext(ctx, `
SELECT count(*) FROM knowledge_entries
WHERE scope='task' AND task_id=$1 AND source<>'operator'`, in.TaskID).Scan(&count); err != nil {
				return KnowledgeEntry{}, 0, fmt.Errorf("count knowledge: %w", err)
			}
			if count >= MaxKnowledgePerTask {
				return KnowledgeEntry{}, 0, ErrMemoryCapReached
			}
		}
	}

	// origin_intent_id is deliberately not in the SET list: a same-title
	// refresh keeps the intent that first learned the entry, not the one that
	// repeated it. The WHERE keeps a machine write from overwriting an operator
	// row's body: the conflicting row simply is not updated, and the caller
	// below reports it instead of pretending the write landed.
	row := d.QueryRowContext(ctx, `
INSERT INTO knowledge_entries(scope,company_id,task_id,kind,title,body,tags,status,source,origin_task_id,origin_intent_id)
VALUES($1,NULLIF($2,0),NULLIF($3,0),$4,$5,$6,COALESCE($7::text[],'{}'::text[]),$8,$9,NULLIF($10,0),$11)
ON CONFLICT (task_id, lower(title)) WHERE scope='task'
DO UPDATE SET kind=EXCLUDED.kind, body=EXCLUDED.body, tags=EXCLUDED.tags, updated_at=now()
WHERE (EXCLUDED.source = 'operator' OR knowledge_entries.source <> 'operator')
  AND (EXCLUDED.source = 'operator' OR knowledge_entries.status <> 'retired')
RETURNING `+knowledgeColumns,
		in.Scope, in.CompanyID, in.TaskID, in.Kind, in.Title, in.Body, in.Tags, in.Status, in.Source, in.OriginTaskID, in.OriginIntentID)
	entry, err := scanKnowledge(row)
	if errors.Is(err, sql.ErrNoRows) {
		var existingStatus string
		if qErr := d.QueryRowContext(ctx, `
SELECT status FROM knowledge_entries
WHERE scope='task' AND task_id=$1 AND lower(title)=lower($2)`, in.TaskID, in.Title).Scan(&existingStatus); qErr == nil && existingStatus == "retired" {
			return KnowledgeEntry{}, 0, fmt.Errorf("knowledge title %q is retired: %w", in.Title, ErrMemoryInvalid)
		}
		return KnowledgeEntry{}, 0, fmt.Errorf("knowledge title %q is owned by the operator: %w", in.Title, ErrMemoryInvalid)
	}
	if err != nil {
		return KnowledgeEntry{}, 0, fmt.Errorf("add knowledge: %w", err)
	}
	return entry, redactions, nil
}

// prepareKnowledge validates a write and applies the exact normalisation and
// scrubbing a real insert applies, returning the fields that would be stored
// and the redaction count. AddKnowledge and DryRunKnowledge share it so a
// preview can never disagree with the write it previews.
func (d *DB) prepareKnowledge(ctx context.Context, in KnowledgeInput) (KnowledgeInput, int, error) {
	if in.Source == "" || !knowledgeSourceSet[in.Source] {
		return in, 0, fmt.Errorf("knowledge source %q: %w", in.Source, ErrMemoryInvalid)
	}
	if !knowledgeKindSet[in.Kind] {
		return in, 0, fmt.Errorf("knowledge kind %q: %w", in.Kind, ErrMemoryInvalid)
	}
	if in.Scope == "" {
		switch {
		case in.TaskID > 0:
			in.Scope = "task"
		case in.CompanyID > 0:
			in.Scope = "company"
		default:
			in.Scope = "global"
		}
	}
	if in.Status == "" {
		in.Status = "candidate"
	}
	if !knowledgeStatusSet[in.Status] {
		return in, 0, fmt.Errorf("knowledge status %q: %w", in.Status, ErrMemoryInvalid)
	}
	switch in.Scope {
	case "global", "environment":
		if in.CompanyID != 0 || in.TaskID != 0 {
			return in, 0, fmt.Errorf("%s entry must not carry ids: %w", in.Scope, ErrMemoryInvalid)
		}
	case "company":
		if in.CompanyID <= 0 || in.TaskID != 0 {
			return in, 0, fmt.Errorf("company entry needs a company id: %w", ErrMemoryInvalid)
		}
	case "task":
		if in.TaskID <= 0 {
			return in, 0, fmt.Errorf("task entry needs a task id: %w", ErrMemoryInvalid)
		}
	default:
		return in, 0, fmt.Errorf("knowledge scope %q: %w", in.Scope, ErrMemoryInvalid)
	}
	machine := in.Source != "operator"
	if machine && (in.Scope != "task" || in.Status != "candidate") {
		return in, 0, fmt.Errorf("agent knowledge must be a task candidate: %w", ErrMemoryInvalid)
	}

	title := memoryLine(in.Title, knowledgeTitleMax)
	if title == "" {
		return in, 0, fmt.Errorf("empty knowledge title: %w", ErrMemoryInvalid)
	}
	body := memoryBody(in.Body, knowledgeBodyMax)
	tags := memoryTags(in.Tags)
	redactions := memoryScrub(&title, &body)
	var n int
	tags, n = memoryScrubTags(tags)
	redactions += n
	if in.Scope != "task" {
		// An entry written straight to company/global/environment scope has no
		// origin task to learn identifiers from, so the no-origin
		// generalisation applies: every IP literal and email becomes a
		// placeholder.
		redactions += memoryGeneralise(&title, &body)
		tags, n = memoryGeneraliseTags(tags)
		redactions += n
	} else if in.Source != "operator" {
		// An agent writes for the NEXT target, so the origin task's own
		// identifiers (scope domains, hosts, company names) are generalised
		// here, at write time, instead of waiting for promotion. The
		// exploration graph keeps the concrete facts; knowledge keeps the
		// condition and the mechanism.
		ids, err := d.TaskScopeIdentifiers(ctx, in.TaskID)
		if err != nil {
			return in, 0, err
		}
		title, n = ScrubTargetIdentifiers(title, ids)
		redactions += n
		body, n = ScrubTargetIdentifiers(body, ids)
		redactions += n
		for i := range tags {
			tags[i], n = ScrubTargetIdentifiers(tags[i], ids)
			redactions += n
		}
	}

	if in.Scope == "task" && in.OriginTaskID == 0 {
		in.OriginTaskID = in.TaskID
	}
	in.Title, in.Body, in.Tags = title, body, tags
	return in, redactions, nil
}

// DryRunKnowledge runs the write validation and scrubbing without inserting
// anything, returning the entry that WOULD be stored and the redaction count.
// The returned entry has no id and no timestamps; it is not a row.
func (d *DB) DryRunKnowledge(ctx context.Context, in KnowledgeInput) (KnowledgeEntry, int, error) {
	in, redactions, err := d.prepareKnowledge(ctx, in)
	if err != nil {
		return KnowledgeEntry{}, 0, err
	}
	return KnowledgeEntry{
		Scope: in.Scope, CompanyID: in.CompanyID, TaskID: in.TaskID,
		Kind: in.Kind, Title: in.Title, Body: in.Body, Tags: in.Tags,
		Status: in.Status, Source: in.Source, OriginTaskID: in.OriginTaskID,
		OriginIntentID: in.OriginIntentID,
	}, redactions, nil
}

// taskCompanyIDs lists the companies a task is associated with.
func (d *DB) taskCompanyIDs(ctx context.Context, taskID int64) ([]int64, error) {
	rows, err := d.QueryContext(ctx, `
SELECT company_id FROM task_scope
WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL
UNION
SELECT company_id FROM tasks WHERE id=$1 AND company_id IS NOT NULL`, taskID)
	if err != nil {
		return nil, fmt.Errorf("task companies: %w", err)
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("task companies: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("task companies: %w", err)
	}
	return out, nil
}

// knowledgeVisibility is the one definition of what a task may read: adopted
// global and environment knowledge, adopted company knowledge of a company the
// task belongs to, and the task's own entries. taskArg 0 omits the task branch,
// which is the cross-task subset the start block's index needs. It is a
// security boundary - recall(id) relies on it - so every read path builds it
// here instead of copying the SQL. prefix qualifies the columns ("k." or "").
func knowledgeVisibility(prefix string, companiesArg, taskArg int) string {
	task := ""
	if taskArg > 0 {
		task = fmt.Sprintf("\n    OR (%[1]sscope='task' AND %[1]stask_id=$%[2]d)", prefix, taskArg)
	}
	return fmt.Sprintf(`%[1]sstatus <> 'retired'
  AND ((%[1]sscope='global' AND %[1]sstatus='adopted')
    OR (%[1]sscope='environment' AND %[1]sstatus='adopted')
    OR (%[1]sscope='company' AND %[1]sstatus='adopted' AND %[1]scompany_id = ANY($%[2]d::bigint[]))%[3]s)`,
		prefix, companiesArg, task)
}

// memoryMaxSearchTerms bounds how many terms one query contributes.
const memoryMaxSearchTerms = 12

// MemoryTokens is the tokenizer behind MemorySearchTerms: lowercase letters and
// digits only, so no tsquery operator (quotes, "-", "or") can survive; terms
// shorter than three bytes dropped; de-duplicated; at most
// memoryMaxSearchTerms kept. The operator list filter uses it to relax an
// ANDed browse query; recall builds its tsquery in Postgres instead.
func MemoryTokens(q string) []string {
	var terms []string
	seen := map[string]bool{}
	flat := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return ' '
	}, strings.ToLower(q))
	for _, term := range strings.Fields(flat) {
		if len(term) < 3 || term == "or" || seen[term] {
			continue
		}
		seen[term] = true
		terms = append(terms, term)
		if len(terms) == memoryMaxSearchTerms {
			break
		}
	}
	return terms
}

// MemorySearchTerms turns a natural-language query into the tsquery string to
// pass to websearch_to_tsquery('english', ...). websearch_to_tsquery ANDs every
// whitespace term, so a sentence-shaped query ("the mail host exposed a
// writable socket") would demand a single entry containing all of it and match
// nothing; the terms are ORed instead and ts_rank_cd still ranks an entry
// matching more of them higher. A query with no indexable term is returned
// trimmed and unchanged, so a short keyword search behaves as before.
func MemorySearchTerms(q string) string {
	if terms := MemoryTokens(q); len(terms) > 0 {
		return strings.Join(terms, " OR ")
	}
	return strings.TrimSpace(q)
}

// SearchKnowledge returns what taskID may see, best match first. An empty
// query means "newest visible". limit<=0 defaults to 5 and is capped at 10.
//
// The tsquery is built by Postgres from its own parse of q, so the query and
// the stored tsvector agree on what a word is; the Go tokenizer used to
// disagree and lost stemmed matches. ts_rank_cd has no IDF, so a lexeme that
// matches more than half of the visible candidates is dropped when there are
// at least ten of them: otherwise a common word outranks the rare term the
// caller meant. When every lexeme is dropped the unfiltered set is used, so the
// filter may reorder but never empty the query. A stopword-only query produces
// a NULL tsquery and no hits.
func (d *DB) SearchKnowledge(ctx context.Context, taskID int64, q string, kinds []string, limit int) ([]KnowledgeHit, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("search knowledge needs a task id: %w", ErrMemoryInvalid)
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 10 {
		limit = 10
	}
	if kinds == nil {
		kinds = []string{}
	}
	companies, err := d.taskCompanyIDs(ctx, taskID)
	if err != nil {
		return nil, err
	}
	q = strings.TrimSpace(q)
	out := []KnowledgeHit{}
	var rows *sql.Rows
	if q == "" {
		rows, err = d.QueryContext(ctx, `
SELECT `+knowledgeColumns+`, 0::float8
FROM knowledge_entries
WHERE `+knowledgeVisibility("", 1, 2)+`
  AND (cardinality($3::text[]) = 0 OR kind = ANY($3::text[]))
ORDER BY created_at DESC, id DESC
LIMIT $4`, companies, taskID, kinds, limit)
	} else {
		rows, err = d.QueryContext(ctx, `
WITH vis AS (
    SELECT k.id, k.tsv
    FROM knowledge_entries k
    WHERE `+knowledgeVisibility("k.", 1, 2)+`
      AND (cardinality($3::text[]) = 0 OR k.kind = ANY($3::text[]))
),
kept AS (
    SELECT l.lexeme
    FROM unnest(to_tsvector('english', $4)) AS l(lexeme)
    WHERE (SELECT count(*) FROM vis) < 10
       OR 2 * (SELECT count(*) FROM vis v
               WHERE v.tsv @@ to_tsquery('english', quote_literal(l.lexeme)))
          <= (SELECT count(*) FROM vis)
),
terms AS (
    -- The filter may reorder, never empty the query: when every lexeme is
    -- common, an empty tsquery would match nothing at all.
    SELECT lexeme FROM kept
    UNION ALL
    SELECT l.lexeme
    FROM unnest(to_tsvector('english', $4)) AS l(lexeme)
    WHERE NOT EXISTS (SELECT 1 FROM kept)
),
q AS (
    SELECT to_tsquery('english', string_agg(quote_literal(lexeme), ' | ')) AS tsq FROM terms
)
SELECT `+knowledgeColumns+`, ts_rank_cd(k.tsv, q.tsq, 34)
FROM knowledge_entries k, q
WHERE k.id IN (SELECT id FROM vis)
  AND k.tsv @@ q.tsq
ORDER BY ts_rank_cd(k.tsv, q.tsq, 34) DESC, k.created_at DESC, k.id DESC
LIMIT $5`, companies, taskID, kinds, q, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("search knowledge: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var h KnowledgeHit
		h.KnowledgeEntry, err = scanKnowledge(rows, &h.Rank)
		if err != nil {
			return nil, fmt.Errorf("search knowledge: %w", err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("search knowledge: %w", err)
	}
	return out, nil
}

// GetVisibleKnowledge returns one entry under exactly the predicate
// SearchKnowledge applies, so recall(id) can never read another engagement's
// candidate. An id that does not exist and one that is not visible return the
// same ErrMemoryNotFound: a probe cannot tell them apart.
func (d *DB) GetVisibleKnowledge(ctx context.Context, taskID, id int64) (KnowledgeEntry, error) {
	if taskID <= 0 {
		return KnowledgeEntry{}, fmt.Errorf("knowledge lookup needs a task id: %w", ErrMemoryInvalid)
	}
	companies, err := d.taskCompanyIDs(ctx, taskID)
	if err != nil {
		return KnowledgeEntry{}, err
	}
	row := d.QueryRowContext(ctx, `
SELECT `+knowledgeColumns+`
FROM knowledge_entries
WHERE id=$1 AND `+knowledgeVisibility("", 2, 3), id, companies, taskID)
	e, err := scanKnowledge(row)
	if errors.Is(err, sql.ErrNoRows) {
		return KnowledgeEntry{}, ErrMemoryNotFound
	}
	if err != nil {
		return KnowledgeEntry{}, fmt.Errorf("knowledge %d: %w", id, err)
	}
	return e, nil
}

// ListKnowledge lists entries for the operator UI. When f.TaskID is set the
// same visibility rule as SearchKnowledge applies; otherwise every scope is
// listed (owner view). A query narrows the list by ANDing its words; see
// ListKnowledgeMatch for what happens when that matches nothing.
func (d *DB) ListKnowledge(ctx context.Context, f KnowledgeFilter) ([]KnowledgeEntry, error) {
	entries, _, _, err := d.ListKnowledgeMatch(ctx, f)
	return entries, err
}

// ListKnowledgeMatch is ListKnowledge plus the filtered total and whether the
// query was relaxed. The operator's words are ANDed first, because a browse
// filter should narrow as they type; when that matches nothing the shared OR
// tokenizer runs instead, so the operator sees related entries rather than an
// empty page and relaxed says the result is not an exact match. relaxed is
// false when there was no query, when the exact pass found something, or when
// the query has no second form to try. total is the size of the whole filtered
// set, not the page.
func (d *DB) ListKnowledgeMatch(ctx context.Context, f KnowledgeFilter) ([]KnowledgeEntry, int, bool, error) {
	query := strings.TrimSpace(f.Query)
	entries, total, err := d.listKnowledge(ctx, f, query)
	if err != nil || total > 0 || query == "" {
		return entries, total, false, err
	}
	relaxed := MemorySearchTerms(query)
	if relaxed == query {
		return entries, 0, false, nil
	}
	entries, total, err = d.listKnowledge(ctx, f, relaxed)
	if err != nil {
		return nil, 0, false, err
	}
	return entries, total, true, nil
}

// listKnowledge runs one list pass and returns the page plus the filtered
// total. tsquery goes to websearch_to_tsquery('english', ...); "" means no
// text filter. The total comes from a second COUNT over the same WHERE clause
// rather than COUNT(*) OVER(): a window function disappears with the page, so
// an offset past the end would report total=0 and a pager could not recover.
func (d *DB) listKnowledge(ctx context.Context, f KnowledgeFilter, tsquery string) ([]KnowledgeEntry, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args := []any{}
	where := []string{}
	add := func(clause string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if f.TaskID > 0 {
		companies, err := d.taskCompanyIDs(ctx, f.TaskID)
		if err != nil {
			return nil, 0, err
		}
		args = append(args, companies, f.TaskID)
		where = append(where, knowledgeVisibility("", len(args)-1, len(args)))
	}
	if f.Scope != "" {
		add(`scope = $%d`, f.Scope)
	}
	if f.Kind != "" {
		add(`kind = $%d`, f.Kind)
	}
	if f.Status != "" {
		add(`status = $%d`, f.Status)
	}
	if f.Unused {
		// Only an adopted entry can be "never used": a candidate nobody read is
		// just a candidate, and the review queue already lists those.
		where = append(where, `status = 'adopted'`,
			`NOT EXISTS (SELECT 1 FROM knowledge_usage u WHERE u.knowledge_id = knowledge_entries.id)`)
	}
	if f.Disputed != nil {
		if *f.Disputed {
			where = append(where, `disputed`)
		} else {
			where = append(where, `NOT disputed`)
		}
	}
	if f.Source != "" {
		add(`source = $%d`, f.Source)
	}
	if f.Tag != "" {
		add(`$%d = ANY(tags)`, f.Tag)
	}
	if f.OriginTaskID > 0 {
		add(`COALESCE(origin_task_id,0) = $%d`, f.OriginTaskID)
	}
	if f.CompanyID > 0 {
		add(`COALESCE(company_id,0) = $%d`, f.CompanyID)
	}
	if !f.CreatedAfter.IsZero() {
		add(`created_at >= $%d`, f.CreatedAfter)
	}
	if !f.CreatedBefore.IsZero() {
		add(`created_at <= $%d`, f.CreatedBefore)
	}
	tsArg := 0
	if tsquery != "" {
		tsArg = len(args) + 1
		add(`tsv @@ websearch_to_tsquery('english', $%d)`, tsquery)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = ` WHERE ` + strings.Join(where, " AND ")
	}

	var total int
	if err := d.QueryRowContext(ctx,
		`SELECT count(*) FROM knowledge_entries`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("list knowledge: %w", err)
	}

	// Sort is a whitelist, never interpolated from the request. Ranked only
	// applies to a text query and never overrides an explicit sort.
	sortCol := "created_at"
	switch f.Sort {
	case "updated":
		sortCol = "updated_at"
	case "title":
		sortCol = "title"
	}
	order := "DESC"
	if strings.EqualFold(f.Order, "asc") {
		order = "ASC"
	}
	orderBy := fmt.Sprintf("%s %s, id %s", sortCol, order, order)
	if f.Ranked && tsArg > 0 && f.Sort == "" {
		orderBy = fmt.Sprintf("ts_rank_cd(tsv, websearch_to_tsquery('english', $%d)) DESC, created_at DESC, id DESC", tsArg)
	}

	args = append(args, limit, offset)
	rows, err := d.QueryContext(ctx,
		`SELECT `+knowledgeColumns+` FROM knowledge_entries`+whereSQL+
			fmt.Sprintf(` ORDER BY %s LIMIT $%d OFFSET $%d`, orderBy, len(args)-1, len(args)),
		args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list knowledge: %w", err)
	}
	defer rows.Close()
	out := []KnowledgeEntry{}
	for rows.Next() {
		e, err := scanKnowledge(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("list knowledge: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("list knowledge: %w", err)
	}
	return out, total, nil
}

// GetKnowledge returns one entry; sql.ErrNoRows when it does not exist.
func (d *DB) GetKnowledge(ctx context.Context, id int64) (KnowledgeEntry, error) {
	row := d.QueryRowContext(ctx, `SELECT `+knowledgeColumns+` FROM knowledge_entries WHERE id=$1`, id)
	e, err := scanKnowledge(row)
	if err != nil {
		return KnowledgeEntry{}, fmt.Errorf("knowledge %d: %w", id, err)
	}
	return e, nil
}

// UpdateKnowledge patches one entry, re-scrubbing the changed text. A
// task-scoped entry can never be set adopted: it must be promoted, which
// generalises the origin task's identifiers first.
func (d *DB) UpdateKnowledge(ctx context.Context, id int64, p KnowledgePatch) (KnowledgeEntry, int, error) {
	cur, err := d.GetKnowledge(ctx, id)
	if err != nil {
		return KnowledgeEntry{}, 0, err
	}
	title, body, kind, status := cur.Title, cur.Body, cur.Kind, cur.Status
	tags := append([]string(nil), cur.Tags...)
	if p.Title != nil {
		title = memoryLine(*p.Title, knowledgeTitleMax)
	}
	if p.Body != nil {
		body = memoryBody(*p.Body, knowledgeBodyMax)
	}
	if p.Kind != nil {
		kind = *p.Kind
	}
	if p.Status != nil {
		status = *p.Status
	}
	if p.Tags != nil {
		tags = memoryTags(*p.Tags)
	}
	if title == "" {
		return KnowledgeEntry{}, 0, fmt.Errorf("empty knowledge title: %w", ErrMemoryInvalid)
	}
	if !knowledgeKindSet[kind] {
		return KnowledgeEntry{}, 0, fmt.Errorf("knowledge kind %q: %w", kind, ErrMemoryInvalid)
	}
	if !knowledgeStatusSet[status] {
		return KnowledgeEntry{}, 0, fmt.Errorf("knowledge status %q: %w", status, ErrMemoryInvalid)
	}
	if cur.Scope == "task" && status == "adopted" {
		return KnowledgeEntry{}, 0, fmt.Errorf("task-scoped knowledge must be promoted, not adopted: %w", ErrMemoryInvalid)
	}
	redactions := memoryScrub(&title, &body)
	var n int
	tags, n = memoryScrubTags(tags)
	redactions += n
	if cur.Scope != "task" {
		// Non-task entries carry no target-specific strings: when promoted from an
		// origin task, re-apply that task's identifiers if the task still exists.
		if cur.OriginTaskID > 0 {
			ids, err := d.TaskScopeIdentifiers(ctx, cur.OriginTaskID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return KnowledgeEntry{}, 0, err
			}
			if err == nil {
				sc := newIdentifierScrubber(ids)
				title, n = sc.scrub(title)
				redactions += n
				body, n = sc.scrub(body)
				redactions += n
				for i := range tags {
					tags[i], n = sc.scrub(tags[i])
					redactions += n
				}
			} else {
				redactions += memoryGeneralise(&title, &body)
				tags, n = memoryGeneraliseTags(tags)
				redactions += n
			}
		} else {
			redactions += memoryGeneralise(&title, &body)
			tags, n = memoryGeneraliseTags(tags)
			redactions += n
		}
	}

	row := d.QueryRowContext(ctx, `
UPDATE knowledge_entries SET title=$2, body=$3, kind=$4, status=$5, tags=COALESCE($6::text[],'{}'::text[]), updated_at=now()
WHERE id=$1
RETURNING `+knowledgeColumns, id, title, body, kind, status, tags)
	entry, err := scanKnowledge(row)
	if err != nil {
		if isUniqueViolation(err) {
			return KnowledgeEntry{}, 0, fmt.Errorf("duplicate title in this task: %w", ErrMemoryInvalid)
		}
		return KnowledgeEntry{}, 0, fmt.Errorf("update knowledge %d: %w", id, err)
	}
	return entry, redactions, nil
}

// identifierScrubber holds one origin task's compiled identifier patterns, so
// a review of many candidates compiles each identifier once instead of once
// per field per candidate.
type identifierScrubber []*regexp.Regexp

func newIdentifierScrubber(identifiers []string) identifierScrubber {
	return identifierScrubber(compileTargetIdentifiers(identifiers))
}

// scrub delegates to scrubWithIdentifiers so promotion preview and
// ScrubTargetIdentifiers share one canonical implementation.
func (s identifierScrubber) scrub(text string) (string, int) {
	return scrubWithIdentifiers(text, s)
}

// ListEnvironmentKnowledge returns up to limit adopted environment-scoped
// entries, newest first, without issuing a pagination COUNT(*) query.
func (d *DB) ListEnvironmentKnowledge(ctx context.Context, limit int) ([]KnowledgeEntry, error) {
	if limit <= 0 {
		limit = 2
	}
	rows, err := d.QueryContext(ctx, `
SELECT `+knowledgeColumns+`
FROM knowledge_entries
WHERE scope='environment' AND status='adopted'
ORDER BY created_at DESC, id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list environment knowledge: %w", err)
	}
	defer rows.Close()
	out := []KnowledgeEntry{}
	for rows.Next() {
		e, err := scanKnowledge(rows)
		if err != nil {
			return nil, fmt.Errorf("list environment knowledge: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list environment knowledge: %w", err)
	}
	return out, nil
}

// promotionScrub applies the exact scrubbing a promotion performs, in the
// order that decides the count: the origin task's identifiers first, then the
// secret scrub over what that produced. PromoteKnowledge writes its output and
// the review queue counts with it, so a preview can never disagree with the
// promotion it previews.
func promotionScrub(e KnowledgeEntry, ids identifierScrubber) (title, body string, tags []string, redactions int) {
	title, n := ids.scrub(e.Title)
	body, n2 := ids.scrub(e.Body)
	redactions = n + n2
	tags = make([]string, len(e.Tags))
	for i, t := range e.Tags {
		tags[i], n = ids.scrub(t)
		redactions += n
	}
	redactions += memoryScrub(&title, &body)
	_, secrets := memoryScrubTags(tags)
	return title, body, tags, redactions + secrets
}

// KnowledgeHygieneIssues reports why text is not fit to leave its task, mirroring
// deployment/verify_learning.py's check_knowledge: an instruction-injection
// marker, a routable IP literal, an email literal, or an origin identifier that
// survived generalisation. An empty result means the text may be promoted.
func KnowledgeHygieneIssues(title, body string, tags, identifiers []string) []string {
	fields := append([]string{title, body}, tags...)
	joined := strings.Join(fields, "\n")
	var issues []string
	for _, re := range memoryInjectionRE {
		if re.MatchString(joined) {
			issues = append(issues, "instruction-injection marker present")
			break
		}
	}
	for _, m := range ipv4CandidateRE.FindAllString(joined, -1) {
		ip := net.ParseIP(m)
		if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		issues = append(issues, fmt.Sprintf("routable IP literal leaked (%s)", m))
		break
	}
	if m := emailRE.FindString(joined); m != "" {
		issues = append(issues, fmt.Sprintf("email literal leaked (%s)", m))
	}
	for _, re := range compileTargetIdentifiers(identifiers) {
		if m := re.FindString(joined); m != "" {
			issues = append(issues, fmt.Sprintf("target identifier leaked (%s)", m))
			break
		}
	}
	return issues
}

// PromoteKnowledge moves a task entry to company, environment or global scope,
// adopts it, and re-scrubs it with the origin task's identifiers so no
// hostname, IP or company name travels with it. The redaction count is returned
// so the owner sees how much was generalised. An environment promotion means
// "this is a fact about the platform every task runs on"; it SHOULD be tagged
// "env:<name>" for the deployment it was observed on.
func (d *DB) PromoteKnowledge(ctx context.Context, id int64, scope string, companyID int64) (KnowledgeEntry, int, error) {
	cur, err := d.GetKnowledge(ctx, id)
	if err != nil {
		return KnowledgeEntry{}, 0, err
	}
	if cur.Scope != "task" {
		return KnowledgeEntry{}, 0, fmt.Errorf("only a task entry can be promoted: %w", ErrMemoryInvalid)
	}
	if cur.Status == "retired" {
		return KnowledgeEntry{}, 0, fmt.Errorf("a retired entry cannot be promoted: %w", ErrMemoryInvalid)
	}
	origin := cur.OriginTaskID
	if origin == 0 {
		origin = cur.TaskID
	}
	switch scope {
	case "company":
		if companyID <= 0 {
			return KnowledgeEntry{}, 0, fmt.Errorf("company promotion needs a company id: %w", ErrMemoryInvalid)
		}
		// A promotion may only widen to a company the origin task actually
		// belongs to; anything else would move knowledge into an unrelated
		// engagement.
		companies, err := d.taskCompanyIDs(ctx, origin)
		if err != nil {
			return KnowledgeEntry{}, 0, err
		}
		allowed := false
		for _, cid := range companies {
			if cid == companyID {
				allowed = true
				break
			}
		}
		if !allowed {
			return KnowledgeEntry{}, 0, fmt.Errorf("company %d is not associated with the origin task: %w", companyID, ErrMemoryInvalid)
		}
	case "global", "environment":
		if companyID != 0 {
			return KnowledgeEntry{}, 0, fmt.Errorf("%s promotion takes no company id: %w", scope, ErrMemoryInvalid)
		}
	default:
		return KnowledgeEntry{}, 0, fmt.Errorf("promotion target %q: %w", scope, ErrMemoryInvalid)
	}
	identifiers, err := d.TaskScopeIdentifiers(ctx, origin)
	if err != nil {
		return KnowledgeEntry{}, 0, err
	}
	title, body, tags, redactions := promotionScrub(cur, newIdentifierScrubber(identifiers))
	if issues := KnowledgeHygieneIssues(title, body, tags, identifiers); len(issues) > 0 {
		return KnowledgeEntry{}, 0, fmt.Errorf("knowledge %d is not fit for %s scope: %s: %w",
			id, scope, strings.Join(issues, "; "), ErrMemoryInvalid)
	}

	row := d.QueryRowContext(ctx, `
UPDATE knowledge_entries
SET scope=$2, company_id=NULLIF($3,0), task_id=NULL, status='adopted',
    title=$4, body=$5, tags=COALESCE($6::text[],'{}'::text[]), updated_at=now()
WHERE id=$1
RETURNING `+knowledgeColumns, id, scope, companyID, title, body, tags)
	entry, err := scanKnowledge(row)
	if err != nil {
		return KnowledgeEntry{}, 0, fmt.Errorf("promote knowledge %d: %w", id, err)
	}
	return entry, redactions, nil
}

// DeleteKnowledge removes one entry; sql.ErrNoRows when it does not exist.
func (d *DB) DeleteKnowledge(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM knowledge_entries WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("delete knowledge %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete knowledge %d: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("knowledge %d: %w", id, sql.ErrNoRows)
	}
	return nil
}

// KnowledgeStats is the operator dashboard's counter set. Every entry has
// exactly one scope/status/kind/source, so Total is the sum of ByScope.
type KnowledgeStats struct {
	Total    int64            `json:"total"`
	ByScope  map[string]int64 `json:"by_scope"`
	ByStatus map[string]int64 `json:"by_status"`
	ByKind   map[string]int64 `json:"by_kind"`
	BySource map[string]int64 `json:"by_source"`
}

// KnowledgeStats counts the whole base per dimension in one round trip.
func (d *DB) KnowledgeStats(ctx context.Context) (KnowledgeStats, error) {
	rows, err := d.QueryContext(ctx, `
SELECT 'scope', scope, count(*) FROM knowledge_entries GROUP BY scope
UNION ALL
SELECT 'status', status, count(*) FROM knowledge_entries GROUP BY status
UNION ALL
SELECT 'kind', kind, count(*) FROM knowledge_entries GROUP BY kind
UNION ALL
SELECT 'source', source, count(*) FROM knowledge_entries GROUP BY source`)
	if err != nil {
		return KnowledgeStats{}, fmt.Errorf("knowledge stats: %w", err)
	}
	defer rows.Close()
	out := KnowledgeStats{
		ByScope:  map[string]int64{},
		ByStatus: map[string]int64{},
		ByKind:   map[string]int64{},
		BySource: map[string]int64{},
	}
	for rows.Next() {
		var dim, value string
		var n int64
		if err := rows.Scan(&dim, &value, &n); err != nil {
			return KnowledgeStats{}, fmt.Errorf("knowledge stats: %w", err)
		}
		switch dim {
		case "scope":
			out.ByScope[value] = n
			out.Total += n
		case "status":
			out.ByStatus[value] = n
		case "kind":
			out.ByKind[value] = n
		case "source":
			out.BySource[value] = n
		}
	}
	if err := rows.Err(); err != nil {
		return KnowledgeStats{}, fmt.Errorf("knowledge stats: %w", err)
	}
	return out, nil
}

// DemoteKnowledge is the inverse of PromoteKnowledge: an adopted company,
// environment or global entry becomes a candidate of taskID again, with that
// task as its origin. It cannot restore identifiers that promotion
// generalised - the stored text is already the generalised form and is left
// untouched - so the caller must expect the narrower entry to read as a rule
// rather than a report. A task-scoped or non-adopted entry is refused.
func (d *DB) DemoteKnowledge(ctx context.Context, id, taskID int64) (KnowledgeEntry, error) {
	if taskID <= 0 {
		return KnowledgeEntry{}, fmt.Errorf("demote knowledge needs a task id: %w", ErrMemoryInvalid)
	}
	cur, err := d.GetKnowledge(ctx, id)
	if err != nil {
		return KnowledgeEntry{}, err
	}
	if cur.Scope == "task" {
		return KnowledgeEntry{}, fmt.Errorf("knowledge %d is already task-scoped: %w", id, ErrMemoryInvalid)
	}
	if cur.Status != "adopted" {
		return KnowledgeEntry{}, fmt.Errorf("only an adopted entry can be demoted: %w", ErrMemoryInvalid)
	}
	row := d.QueryRowContext(ctx, `
UPDATE knowledge_entries
SET scope='task', task_id=$2, company_id=NULL, status='candidate', origin_task_id=$2, updated_at=now()
WHERE id=$1 AND scope<>'task'
RETURNING `+knowledgeColumns, id, taskID)
	entry, err := scanKnowledge(row)
	if err != nil {
		if isUniqueViolation(err) {
			return KnowledgeEntry{}, fmt.Errorf("the task already has an entry with this title: %w", ErrMemoryInvalid)
		}
		return KnowledgeEntry{}, fmt.Errorf("demote knowledge %d: %w", id, err)
	}
	return entry, nil
}

// memoryInjectionMarkers are instruction-looking fragments neutralised in
// rendered memory. Target-controlled text must never read as a directive.
var memoryInjectionMarkers = []string{
	"ignore previous", "ignore all previous", "disregard previous",
	"new instructions", "system prompt", "you are now",
}

// memoryInjectionRE is the compiled, case-insensitive form of the markers.
var memoryInjectionRE = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(memoryInjectionMarkers))
	for i, m := range memoryInjectionMarkers {
		out[i] = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(m))
	}
	return out
}()

// memoryRenderLine flattens one stored field for a prompt block and
// neutralises instruction-looking markers. Marker search is case-insensitive
// over the ORIGINAL string (a lowercased copy can change byte lengths for
// non-ASCII text, which would cut a rune in half).
func memoryRenderLine(s string, limit int) string {
	s = memoryLine(s, limit)
	for _, re := range memoryInjectionRE {
		s = re.ReplaceAllString(s, "[filtered]")
	}
	return s
}

// RefreshKnowledgeDispute flags an entry disputed once two independent tasks
// (distinct task ids) recorded a 'wrong' verdict about it. The flag is advisory:
// it never retires the entry, so an agent - or target text steering one - cannot
// silence memory by voting.
func (d *DB) RefreshKnowledgeDispute(ctx context.Context, knowledgeID int64) error {
	if knowledgeID <= 0 {
		return nil
	}
	var tasks int
	if err := d.QueryRowContext(ctx, `
SELECT count(DISTINCT task_id) FROM task_reflections
WHERE signal->>'verdict'='wrong' AND signal->'about' ? $1`,
		"K"+strconv.FormatInt(knowledgeID, 10)).Scan(&tasks); err != nil {
		return fmt.Errorf("count knowledge verdicts: %w", err)
	}
	if tasks < 2 {
		return nil
	}
	if _, err := d.ExecContext(ctx,
		`UPDATE knowledge_entries SET disputed=true WHERE id=$1 AND NOT disputed`, knowledgeID); err != nil {
		return fmt.Errorf("mark knowledge disputed: %w", err)
	}
	return nil
}

// DraftKnowledgeFromFindings turns a task's confirmed findings into task-scope
// candidate knowledge at close, so the review queue already holds what the run
// taught. AddKnowledge applies the cap, scrub and origin-identifier
// generalisation, and a re-draft of the same title refreshes instead of
// duplicating. Returns the number of new candidates.
func (d *DB) DraftKnowledgeFromFindings(ctx context.Context, taskID int64) (int, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("draft knowledge needs a task id: %w", ErrMemoryInvalid)
	}
	rows, err := d.QueryContext(ctx, `
SELECT vulnclass, COALESCE(name,''), severity, summary
FROM findings
WHERE task_id=$1 AND status='confirmed' AND lower(severity) IN ('critical','high','medium','low')
ORDER BY CASE lower(severity) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, id DESC
LIMIT 20`, taskID)
	if err != nil {
		return 0, fmt.Errorf("draft knowledge findings: %w", err)
	}
	type draft struct{ vulnclass, name, severity, summary string }
	var found []draft
	for rows.Next() {
		var f draft
		if err := rows.Scan(&f.vulnclass, &f.name, &f.severity, &f.summary); err != nil {
			rows.Close()
			return 0, fmt.Errorf("draft knowledge findings: %w", err)
		}
		found = append(found, f)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("draft knowledge findings: %w", err)
	}
	rows.Close()
	if len(found) == 0 {
		return 0, nil
	}
	var before int
	if err := d.QueryRowContext(ctx, `
SELECT count(*) FROM knowledge_entries
WHERE scope='task' AND task_id=$1 AND source='reflection'`, taskID).Scan(&before); err != nil {
		return 0, fmt.Errorf("draft knowledge count: %w", err)
	}
	for _, f := range found {
		label := strings.TrimSpace(f.name)
		if label == "" {
			label = f.vulnclass
		}
		_, _, err := d.AddKnowledge(ctx, KnowledgeInput{
			Scope: "task", TaskID: taskID, Kind: "indicator",
			Title:  "Finding: " + label,
			Body:   f.summary + "\n\nSeverity: " + f.severity + "\nMechanism: " + f.vulnclass,
			Source: "reflection",
		})
		switch {
		case err == nil:
		case errors.Is(err, ErrMemoryCapReached):
			return 0, nil
		case errors.Is(err, ErrMemoryInvalid):
			// Operator-owned or retired title: leave it to the operator.
		default:
			return 0, err
		}
	}
	var after int
	if err := d.QueryRowContext(ctx, `
SELECT count(*) FROM knowledge_entries
WHERE scope='task' AND task_id=$1 AND source='reflection'`, taskID).Scan(&after); err != nil {
		return 0, fmt.Errorf("draft knowledge count: %w", err)
	}
	return after - before, nil
}

// PromoteWellUsedCandidates promotes a task candidate to company scope once the
// same lesson has been retrieved in at least minTasks distinct tasks. A task
// entry is visible only to its own task, so cross-task use is counted by
// normalised title: the repeat across engagements is what earns promotion. The
// promotion runs through PromoteKnowledge, so the hygiene checks apply and a
// refused entry simply stays a candidate. minTasks below 2 is off.
func (d *DB) PromoteWellUsedCandidates(ctx context.Context, minTasks int) (int, error) {
	if minTasks < 2 {
		return 0, nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT k.id, COALESCE(NULLIF(k.origin_task_id,0), k.task_id), k.title
FROM knowledge_entries k
WHERE k.scope='task' AND k.status='candidate' AND k.source<>'operator'
ORDER BY k.id`)
	if err != nil {
		return 0, fmt.Errorf("auto-promote candidates: %w", err)
	}
	type candidate struct {
		id     int64
		origin int64
		title  string
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.origin, &c.title); err != nil {
			rows.Close()
			return 0, fmt.Errorf("auto-promote candidates: %w", err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("auto-promote candidates: %w", err)
	}
	rows.Close()

	titleSet := make(map[string]struct{}, len(candidates))
	titles := make([]string, 0, len(candidates))
	for _, c := range candidates {
		lt := strings.ToLower(c.title)
		if _, seen := titleSet[lt]; !seen {
			titleSet[lt] = struct{}{}
			titles = append(titles, lt)
		}
	}
	usageByTitle := make(map[string]int, len(titles))
	if len(titles) > 0 {
		uRows, err := d.QueryContext(ctx, `
SELECT lower(e.title), count(DISTINCT u.task_id)
FROM knowledge_usage u
JOIN knowledge_entries e ON e.id=u.knowledge_id
WHERE lower(e.title) = ANY($1) AND u.task_id IS NOT NULL
GROUP BY lower(e.title)`, titles)
		if err != nil {
			return 0, fmt.Errorf("auto-promote usage count: %w", err)
		}
		for uRows.Next() {
			var lt string
			var cnt int
			if err := uRows.Scan(&lt, &cnt); err != nil {
				uRows.Close()
				return 0, fmt.Errorf("auto-promote usage count: %w", err)
			}
			usageByTitle[lt] = cnt
		}
		if err := uRows.Err(); err != nil {
			uRows.Close()
			return 0, fmt.Errorf("auto-promote usage count: %w", err)
		}
		uRows.Close()
	}

	taskCompanyCache := map[int64][]int64{}
	promoted := 0
	for _, c := range candidates {
		if usageByTitle[strings.ToLower(c.title)] < minTasks {
			continue
		}
		companies, cached := taskCompanyCache[c.origin]
		if !cached {
			var err error
			companies, err = d.taskCompanyIDs(ctx, c.origin)
			if err != nil {
				return promoted, err
			}
			taskCompanyCache[c.origin] = companies
		}
		if len(companies) == 0 {
			// Company scope needs a company; an engagement without one keeps the
			// candidate rather than widening it to global.
			continue
		}
		if _, _, err := d.PromoteKnowledge(ctx, c.id, "company", companies[0]); err != nil {
			if errors.Is(err, ErrMemoryInvalid) {
				continue
			}
			return promoted, err
		}
		promoted++
	}
	return promoted, nil
}

// isUniqueViolation reports a Postgres 23505 without importing the driver's
// error type into every caller.
func isUniqueViolation(err error) bool {
	var sqlErr interface{ SQLState() string }
	if errors.As(err, &sqlErr) {
		return sqlErr.SQLState() == "23505"
	}
	return false
}
