package intercept

// BatchDecideResult is one pending request's outcome in a batch decision.
type BatchDecideResult struct {
	ID    int64  `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// DecideMany applies one decision to several pending requests. Each id goes
// through Decide, so the waiter wake-up and the audit row are identical to a
// single decide; one id failing (already decided, gone) is reported for that id
// and does not stop the others.
func (i *Interceptor) DecideMany(ids []int64, allowed bool) []BatchDecideResult {
	out := make([]BatchDecideResult, 0, len(ids))
	for _, id := range ids {
		res := BatchDecideResult{ID: id, OK: true}
		if err := i.Decide(id, allowed); err != nil {
			res.OK, res.Error = false, err.Error()
		}
		out = append(out, res)
	}
	return out
}
