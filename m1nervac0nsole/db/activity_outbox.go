package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
)

// activityOutboxMaxAttempts is how many times a row may fail AppendActivity
// before it is dropped. One stuck row must not sit at the head of the queue
// and keep every later row from being replayed.
const activityOutboxMaxAttempts = 5

// activityOutboxPayload is Activity plus Detail. Activity.Detail is omitted
// from ordinary JSON (the list payload stays small); the outbox has to keep it
// so a replayed row is the same step that failed to store.
type activityOutboxPayload struct {
	Activity
	Detail string `json:"detail,omitempty"`
}

func marshalActivity(a Activity) ([]byte, error) {
	return json.Marshal(activityOutboxPayload{Activity: a, Detail: a.Detail})
}

func unmarshalActivity(raw []byte) (Activity, error) {
	var payload activityOutboxPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Activity{}, err
	}
	a := payload.Activity
	a.Detail = payload.Detail
	return a, nil
}

// EnqueueActivity keeps one activity that AppendActivity could not store. When
// the exploration row itself is gone the outbox row stays until it is dropped
// after activityOutboxMaxAttempts or the task is deleted.
func (s *ExplorationStore) EnqueueActivity(a Activity, cause string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("activity outbox: no store")
	}
	raw, err := marshalActivity(a)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, $2::jsonb, $3)`, s.expID, string(raw), cause)
	return err
}

// FlushActivityOutbox inserts queued activities in order and deletes each row
// that lands. The insert and the delete commit together, so a crash cannot
// leave the activity stored and the outbox row still queued. A row that still
// cannot be inserted stays, with its attempt count increased, and the flush
// continues with the next row. After activityOutboxMaxAttempts the row is
// dropped and logged. A payload that cannot be decoded is discarded.
func (s *ExplorationStore) FlushActivityOutbox() (int, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("activity outbox: no store")
	}
	rows, err := s.db.Query(`SELECT id, payload, attempts FROM activity_outbox WHERE exploration_id=$1 ORDER BY id`, s.expID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type item struct {
		id       int64
		payload  []byte
		attempts int
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.payload, &it.attempts); err != nil {
			return 0, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	stored := 0
	for _, it := range items {
		a, err := unmarshalActivity(it.payload)
		if err != nil {
			if _, delErr := s.db.Exec(`DELETE FROM activity_outbox WHERE id=$1`, it.id); delErr != nil {
				return stored, delErr
			}
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return stored, err
		}
		if err := appendActivityTx(tx, s.expID, a); err != nil {
			_ = tx.Rollback()
			next := it.attempts + 1
			if next >= activityOutboxMaxAttempts {
				log.Printf("[activity] outbox entry dropped (outbox_id=%d exploration_id=%d attempts=%d): %v", it.id, s.expID, next, err)
				if _, delErr := s.db.Exec(`DELETE FROM activity_outbox WHERE id=$1`, it.id); delErr != nil {
					return stored, delErr
				}
				continue
			}
			if _, updErr := s.db.Exec(`UPDATE activity_outbox SET attempts=$2, last_error=$3 WHERE id=$1`, it.id, next, err.Error()); updErr != nil {
				return stored, updErr
			}
			continue
		}
		if _, err := tx.Exec(`DELETE FROM activity_outbox WHERE id=$1`, it.id); err != nil {
			_ = tx.Rollback()
			return stored, err
		}
		if err := tx.Commit(); err != nil {
			return stored, err
		}
		stored++
	}
	return stored, nil
}

// FlushAllActivityOutboxes replays every queued activity, across explorations.
// It runs once on startup and once before shutdown (manager.Close), so a crash
// leaves at most the rows between the last flush and the process exit.
func (d *DB) FlushAllActivityOutboxes() (int, error) {
	if d == nil {
		return 0, nil
	}
	rows, err := d.Query(`SELECT DISTINCT exploration_id FROM activity_outbox ORDER BY exploration_id`)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	total := 0
	for _, id := range ids {
		n, err := d.Exploration(id).FlushActivityOutbox()
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// appendActivityTx is the transactional insert FlushActivityOutbox uses. It
// mirrors AppendActivity's column mapping so a replayed row is indistinguishable
// from the original write.
func appendActivityTx(tx *sql.Tx, expID int64, a Activity) error {
	metadata := a.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	_, err := tx.Exec(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15)`, expID, a.NodeID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError, utf8Clean(a.Summary), utf8Clean(a.Detail),
		metadata, a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens, a.MainSeg)
	return err
}
