// Package kb loads structured tactical cards. A card describes fingerprints,
// falsification checks and oracle criteria; it guides an audit but never
// changes a deterministic verdict.
package kb

import (
	"embed"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/canglong/canglong/internal/model"
)

//go:embed cards/default.yaml
var cardFiles embed.FS

type fileCard struct {
	card model.TacticalCard
	path string
}

// Library holds embedded and operator-supplied cards.
type Library struct {
	mu    sync.Mutex
	dir   string
	cards map[string]fileCard
}

// Open loads embedded cards plus <data>/kb/*.yaml / *.yml.
func Open(dataDir string) (*Library, error) {
	dir := filepath.Join(dataDir, "kb")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	l := &Library{dir: dir, cards: map[string]fileCard{}}
	if b, err := cardFiles.ReadFile("cards/default.yaml"); err == nil {
		for _, card := range parseCards(string(b)) {
			l.cards[card.ID] = fileCard{card: card}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, card := range parseCards(string(b)) {
			l.cards[card.ID] = fileCard{card: card, path: path}
		}
	}
	return l, nil
}

// All returns cards sorted by name.
func (l *Library) All() []model.TacticalCard {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]model.TacticalCard, 0, len(l.cards))
	for _, fc := range l.cards {
		out = append(out, fc.card)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Match scores cards against a task's languages, frameworks, domains and CWEs.
func (l *Library) Match(languages, frameworks, domains, cwes []string) []model.TacticalCard {
	l.mu.Lock()
	defer l.mu.Unlock()
	type scored struct {
		card  model.TacticalCard
		score int
	}
	var out []scored
	for _, fc := range l.cards {
		card := fc.card
		score := 0
		if len(card.Languages) > 0 {
			if !intersects(card.Languages, languages) {
				continue
			}
			score += 2
		}
		if len(card.Domains) > 0 && intersects(card.Domains, domains) {
			score += 3
		}
		if len(card.CWEs) > 0 && intersectsCI(card.CWEs, cwes) {
			score += 3
		}
		if len(card.Frameworks) > 0 && intersectsCI(card.Frameworks, frameworks) {
			score += 4
		}
		if len(card.Fingerprints) > 0 {
			for _, fp := range card.Fingerprints {
				for _, lang := range languages {
					if strings.EqualFold(fp, lang) {
						score++
					}
				}
			}
		}
		if score > 0 {
			out = append(out, scored{card: card, score: score})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		return out[i].card.Name < out[j].card.Name
	})
	res := make([]model.TacticalCard, 0, len(out))
	for _, s := range out {
		res = append(res, s.card)
		if len(res) >= 12 {
			break
		}
	}
	return res
}

// Save writes an operator card into the KB directory and replaces it in memory.
func (l *Library) Save(card model.TacticalCard) error {
	card.ID = strings.TrimSpace(card.ID)
	card.Name = strings.TrimSpace(card.Name)
	if card.ID == "" || card.Name == "" {
		return errors.New("战术卡需要 id 和 name")
	}
	for _, r := range card.ID {
		if !(r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return errors.New("战术卡 id 只能包含字母、数字、-、_、.")
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	path := filepath.Join(l.dir, card.ID+".yaml")
	if err := os.WriteFile(path, []byte(renderCard(card)), 0o600); err != nil {
		return err
	}
	l.cards[card.ID] = fileCard{card: card, path: path}
	return nil
}

// Delete removes an operator card. Embedded cards reappear on restart.
func (l *Library) Delete(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	fc, ok := l.cards[id]
	if !ok {
		return errors.New("战术卡不存在")
	}
	if fc.path != "" {
		if err := os.Remove(fc.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	delete(l.cards, id)
	return nil
}

func parseCards(text string) []model.TacticalCard {
	var out []model.TacticalCard
	for _, block := range splitDocs(text) {
		card := model.TacticalCard{}
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			key = strings.ToLower(strings.TrimSpace(key))
			val = unquote(strings.TrimSpace(val))
			switch key {
			case "id":
				card.ID = val
			case "name":
				card.Name = val
			case "description":
				card.Description = val
			case "languages":
				card.Languages = splitList(val)
			case "frameworks":
				card.Frameworks = splitList(val)
			case "domains":
				card.Domains = splitList(val)
			case "cwes":
				card.CWEs = splitList(val)
			case "fingerprints":
				card.Fingerprints = splitList(val)
			case "attack_patterns":
				card.AttackPatterns = splitList(val)
			case "falsify_checks", "false_checks":
				card.FalsifyChecks = splitList(val)
			case "oracle_criteria":
				card.OracleCriteria = splitList(val)
			case "remediation":
				card.Remediation = val
			}
		}
		if card.ID != "" && card.Name != "" {
			out = append(out, card)
		}
	}
	return out
}

func splitDocs(text string) []string {
	var docs []string
	var current strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "---" {
			if strings.TrimSpace(current.String()) != "" {
				docs = append(docs, current.String())
			}
			current.Reset()
			continue
		}
		current.WriteString(line)
		current.WriteString("\n")
	}
	if strings.TrimSpace(current.String()) != "" {
		docs = append(docs, current.String())
	}
	return docs
}

func splitList(s string) []string {
	s = strings.ReplaceAll(s, "；", ";")
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' }) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func unquote(s string) string {
	if len(s) >= 2 {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func intersects(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func intersectsCI(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

func renderCard(card model.TacticalCard) string {
	var b strings.Builder
	write := func(key, val string) {
		if strings.TrimSpace(val) != "" {
			b.WriteString(key + ": " + strconv.Quote(val) + "\n")
		}
	}
	write("id", card.ID)
	write("name", card.Name)
	write("description", card.Description)
	writeList := func(key string, vals []string) {
		if len(vals) > 0 {
			b.WriteString(key + ": " + strings.Join(vals, ", ") + "\n")
		}
	}
	writeList("languages", card.Languages)
	writeList("frameworks", card.Frameworks)
	writeList("domains", card.Domains)
	writeList("cwes", card.CWEs)
	writeList("fingerprints", card.Fingerprints)
	writeList("attack_patterns", card.AttackPatterns)
	writeList("falsify_checks", card.FalsifyChecks)
	writeList("oracle_criteria", card.OracleCriteria)
	write("remediation", card.Remediation)
	return b.String()
}
