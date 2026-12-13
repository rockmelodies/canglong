package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/report"
)

// finding returns the enriched report entry for one finding, so the findings
// drawer and the downloadable report always agree on CVSS / context / patch.
func (s *Server) finding(w http.ResponseWriter, r *http.Request) {
	res, ok := s.Store.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if !s.allow(w, r, auth.PermEngagementRead, res.Engagement, "") {
		return
	}
	fr, ok := report.Finding(res, r.PathValue("findingID"))
	if !ok {
		writeErr(w, http.StatusNotFound, "发现不存在")
		return
	}
	writeJSON(w, http.StatusOK, fr)
}

// engagementEvents streams a running engagement's events over SSE. It sends the
// current snapshot plus a status frame on connect, then appends new events and
// closes once the engagement reaches a terminal state.
func (s *Server) engagementEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, ok := s.Store.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if !s.allow(w, r, auth.PermEngagementRead, res.Engagement, "") {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "当前环境不支持流式响应")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	statusPayload := func(res *model.Result) []byte {
		b, _ := json.Marshal(map[string]any{
			"status":     res.Engagement.Status,
			"stage":      res.Engagement.Stage,
			"updated_at": res.Engagement.UpdatedAt,
			"stats":      res.Stats,
		})
		return b
	}
	writeEvent := func(event string, data []byte) {
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
		flusher.Flush()
	}

	writeEvent("status", statusPayload(res))
	seen := len(res.Events)
	for _, ev := range res.Events {
		b, _ := json.Marshal(ev)
		writeEvent("event", b)
	}
	lastStatus, lastStage, lastStats := res.Engagement.Status, res.Engagement.Stage, res.Stats

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			cur, ok := s.Store.Get(id)
			if !ok {
				return
			}
			if len(cur.Events) > seen {
				for _, ev := range cur.Events[seen:] {
					b, _ := json.Marshal(ev)
					writeEvent("event", b)
				}
				seen = len(cur.Events)
			}
			if cur.Engagement.Status != lastStatus || cur.Engagement.Stage != lastStage || cur.Stats != lastStats {
				writeEvent("status", statusPayload(cur))
				lastStatus, lastStage, lastStats = cur.Engagement.Status, cur.Engagement.Stage, cur.Stats
			}
			if cur.Engagement.Status != "running" {
				return
			}
		}
	}
}
