package report

import (
	"time"

	"github.com/canglong/canglong/internal/model"
)

// Report is the structured, machine-readable report. HTML, JSON and SARIF
// render from this shape.
type Report struct {
	GeneratedAt  string             `json:"generated_at"`
	Engagement   model.Engagement   `json:"engagement"`
	Summary      model.FactSummary  `json:"summary"`
	Stats        model.Stats        `json:"stats"`
	Score        int                `json:"score"`
	Grade        string             `json:"grade"`
	Risk         map[string]int     `json:"risk"`
	Coverage     []model.Coverage   `json:"coverage"`
	Cards        []model.TacticalCard `json:"tactical_cards,omitempty"`
	TopFixes     []TopFix           `json:"top_fixes"`
	Findings     []FindingReport    `json:"findings"`
}

type TopFix struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Location    string `json:"location"`
	Remediation string `json:"remediation"`
}

type FindingReport struct {
	Finding  model.Finding `json:"finding"`
	CVSS     CVSS          `json:"cvss"`
	Code     []CodeLine    `json:"code,omitempty"`
	Path     []TaintStep   `json:"path,omitempty"`
	Patch    string        `json:"patch,omitempty"`
}

type CVSS struct {
	Score  float64 `json:"score"`
	Vector string  `json:"vector"`
	Level  string  `json:"level"`
}

type CodeLine struct {
	Number int    `json:"number"`
	Text   string `json:"text"`
	Hit    bool   `json:"hit"`
}

type TaintStep struct {
	Kind string `json:"kind"` // source, propagation, sanitizer, sink, evidence
	Text string `json:"text"`
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }
