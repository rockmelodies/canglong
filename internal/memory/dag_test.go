package memory

import (
	"testing"

	"github.com/canglong/canglong/internal/model"
)

func TestSliceKeepsOnlyTheGoal(t *testing.T) {
	d := New()
	d.Add(model.Node{ID: "fact", Kind: "fact", Title: "fact"})
	d.Add(model.Node{ID: "g1", Kind: "goal", GoalID: "g1", Title: "g1"})
	d.Add(model.Node{ID: "g2", Kind: "goal", GoalID: "g2", Title: "g2"})
	d.Add(model.Node{ID: "h1", Kind: "hypothesis", GoalID: "g1", Title: "h1"})
	d.Add(model.Node{ID: "h2", Kind: "hypothesis", GoalID: "g2", Title: "h2"})
	d.Link("g1", "h1", "assigns")
	d.Link("g2", "h2", "assigns")
	d.Link("fact", "g1", "scopes")

	got := d.Slice("g1")
	seen := map[string]bool{}
	for _, n := range got.Nodes {
		seen[n.ID] = true
	}
	if !seen["h1"] || !seen["fact"] || !seen["g1"] {
		t.Fatalf("切片缺少节点: %+v", got.Nodes)
	}
	if seen["h2"] || seen["g2"] {
		t.Fatalf("切片混入了其他目标: %+v", got.Nodes)
	}
	if len(got.Edges) != 2 {
		t.Fatalf("边数量 = %d", len(got.Edges))
	}
}
