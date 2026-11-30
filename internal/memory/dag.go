// Package memory 保存以目标为中心的有向记忆，而不是膨胀的对话历史。
package memory

import "github.com/canglong/canglong/internal/model"

type DAG struct {
	graph model.MemoryGraph
}

func New() *DAG {
	return &DAG{}
}

func (d *DAG) Add(n model.Node) {
	d.graph.Nodes = append(d.graph.Nodes, n)
}

func (d *DAG) Link(from, to, rel string) {
	if from == "" || to == "" {
		return
	}
	d.graph.Edges = append(d.graph.Edges, model.Edge{From: from, To: to, Rel: rel})
}

func (d *DAG) SetStatus(id, status string) {
	for i := range d.graph.Nodes {
		if d.graph.Nodes[i].ID == id {
			d.graph.Nodes[i].Status = status
		}
	}
}

func (d *DAG) Graph() model.MemoryGraph {
	return d.graph
}

// Slice 返回某个目标的记忆切片，并带上共享的事实根节点。
func (d *DAG) Slice(goalID string) model.MemoryGraph {
	if goalID == "" {
		return d.graph
	}
	ids := map[string]bool{}
	var nodes []model.Node
	for _, n := range d.graph.Nodes {
		if n.GoalID == goalID || n.Kind == "fact" {
			nodes = append(nodes, n)
			ids[n.ID] = true
		}
	}
	var edges []model.Edge
	for _, e := range d.graph.Edges {
		if ids[e.From] && ids[e.To] {
			edges = append(edges, e)
		}
	}
	return model.MemoryGraph{Nodes: nodes, Edges: edges}
}
