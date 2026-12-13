package llm

import (
	"context"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/control"
)

type UsageAgg = control.UsageAgg
type UsageTotals = control.UsageTotals

// Meter records one model call into the control store. It never blocks the
// caller's error path: failures are returned for logging but callers may ignore.
type Meter struct {
	store control.Store
}

func NewMeter(store control.Store) *Meter { return &Meter{store: store} }

func (m *Meter) Record(ctx context.Context, engagementID string, role Role, p Provider, resp ChatResponse, latency time.Duration, callErr error) error {
	if m == nil || m.store == nil {
		return nil
	}
	cost := int64(resp.PromptTokens)*p.InputCostMicrosPer1K/1000 +
		int64(resp.CompletionTokens)*p.OutputCostMicrosPer1K/1000
	errText := ""
	if callErr != nil {
		errText = sanitizeError(callErr.Error())
	}
	return m.store.RecordUsage(ctx, control.Usage{
		EngagementID: engagementID, Role: string(role), ProviderID: p.ID, Model: p.Model,
		PromptTokens: resp.PromptTokens, CompletionTokens: resp.CompletionTokens,
		CostMicros: cost, LatencyMS: latency.Milliseconds(), Error: errText,
	})
}

func (m *Meter) Summary(ctx context.Context, engagementID string, limit int) (UsageTotals, []UsageAgg, error) {
	if m == nil || m.store == nil {
		return UsageTotals{}, nil, nil
	}
	return m.store.UsageSummary(ctx, engagementID, limit)
}

func sanitizeError(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}
