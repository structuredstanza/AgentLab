package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/netpolicy"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/traffic"
)

// HAR 1.2 import/export for the traffic page. Import is scope-checked: every
// entry's host must be authorized for the task it is stored under.

const maxTrafficHARBytes = traffic.DefaultHARMaxImportBytes

// parseTrafficPageQuery mirrors the filters getTraffic accepts, so an export
// selects exactly what the page shows.
func parseTrafficPageQuery(q url.Values) traffic.PageQuery {
	return traffic.PageQuery{
		Host:    q.Get("host"),
		TaskID:  int64(atoiDefault(q.Get("task_id"), 0)),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort:    q.Get("sort"),
		Order:   q.Get("order"),
	}
}

// importTrafficHAR accepts a raw HAR 1.2 document (capped at 32 MiB) and imports
// valid entries into the traffic store with deterministic ids. task_id is
// required: each entry's host is checked against that task's policy.
func (s *Server) importTrafficHAR(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	taskID := int64(atoiDefault(r.URL.Query().Get("task_id"), 0))
	if taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id is required: HAR hosts are scope-checked against the task's policy")
		return
	}
	sess, err := s.session(r.Context(), netpolicy.CallerChat, taskID, 0, netpolicy.PurposeTesting)
	if err != nil {
		writeErr(w, http.StatusForbidden, "no session for this task: "+err.Error())
		return
	}
	auth := netpolicy.NewAuthorizer(s.m.pg)
	opts := traffic.HARImportOptions{TaskID: taskID, AllowHost: func(u *url.URL) error {
		dest, refusal := researchDestination(u.String())
		if refusal != "" {
			return errors.New(refusal)
		}
		if dec := auth.Authorize(r.Context(), sess, dest); !dec.Allow {
			return errors.New(dec.Reason)
		}
		return nil
	}}

	body := http.MaxBytesReader(w, r.Body, maxTrafficHARBytes)
	raw, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "HAR payload exceeds 32 MiB limit")
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read HAR body: "+err.Error())
		return
	}
	res, err := tr.ImportHAR(raw, opts)
	switch {
	case errors.Is(err, traffic.ErrHARTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	case errors.Is(err, traffic.ErrInvalidHAR):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// exportTrafficHAR exports selected ids (?ids=a,b) or everything matching the
// page filters as a HAR 1.2 document in stable chronological order.
func (s *Server) exportTrafficHAR(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	var ids []string
	for _, id := range strings.Split(r.URL.Query().Get("ids"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	doc, meta, err := tr.ExportHAR(parseTrafficPageQuery(r.URL.Query()), ids, traffic.HARExportOptions{})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="m1nervac0nsole-traffic.har"`)
	w.Header().Set("X-M1nervac0nsole-HAR-Truncated", strconv.FormatBool(meta.Truncated))
	w.Header().Set("X-M1nervac0nsole-HAR-Exported", strconv.Itoa(meta.Exported))
	w.Header().Set("X-M1nervac0nsole-HAR-Matched", strconv.Itoa(meta.TotalMatched))
	if meta.Truncated {
		w.Header().Set("X-M1nervac0nsole-HAR-Truncated-Reason", meta.TruncatedReason)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

// getTrafficMessages returns a WebSocket exchange's transcript page, optionally
// one direction only.
func (s *Server) getTrafficMessages(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusNotFound, "traffic disabled")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing id")
		return
	}
	q := r.URL.Query()
	rows, total, err := tr.StreamMessages(id, q.Get("direction"), atoiDefault(q.Get("offset"), 0), atoiDefault(q.Get("limit"), 100))
	switch {
	case errors.Is(err, traffic.ErrBadStreamDirection):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": rows, "total": total})
}
