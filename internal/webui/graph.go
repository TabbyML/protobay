package webui

import (
	"cmp"
	"slices"

	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// Dependency graph SVG geometry (pixels).
const (
	graphNodeWidth  = 220
	graphNodeHeight = 44
	graphGapX       = 28
	graphGapY       = 56
	graphMargin     = 16
)

// graphNodeInfo names the module of one graph commit.
type graphNodeInfo struct {
	Owner    string
	Module   string
	CommitID string
}

// svgNode is a positioned graph node.
type svgNode struct {
	graphNodeInfo
	X, Y  int
	TextX int
	Root  bool
	Layer int
}

// svgEdge is a direct-dependency edge between node borders.
type svgEdge struct {
	X1, Y1, X2, Y2 int
}

// depTreeNode is one entry of the accessible nested-list fallback.
type depTreeNode struct {
	graphNodeInfo
	Children []*depTreeNode
	// Repeat marks a node already expanded elsewhere in the list.
	Repeat bool
}

// graphView is the rendered dependency graph of one root commit.
type graphView struct {
	Width, Height         int
	NodeWidth, NodeHeight int
	Nodes                 []svgNode
	Edges                 []svgEdge
	Tree                  *depTreeNode
	Deps                  []graphNodeInfo // transitive deps (root excluded), sorted by name
	DirectCount           int
}

// layoutGraph places commits in layers by longest path from the root (a
// layered DAG) and draws one edge per direct dependency edge between known nodes.
func layoutGraph(rootID string, commits []storage.Commit, info map[string]graphNodeInfo, edges []registry.GraphEdge) graphView {
	children := map[string][]string{}
	for _, e := range edges {
		if _, ok := info[e.ToCommitID]; !ok {
			continue
		}
		if _, ok := info[e.FromCommitID]; !ok {
			continue
		}
		children[e.FromCommitID] = append(children[e.FromCommitID], e.ToCommitID)
	}
	for id := range children {
		slices.SortFunc(children[id], func(a, b string) int { return compareNodes(info[a], info[b]) })
	}

	// Longest-path layering; dependency graphs are acyclic.
	layer := map[string]int{rootID: 0}
	var visit func(id string, depth int)
	visit = func(id string, depth int) {
		if d, ok := layer[id]; ok && d >= depth && id != rootID {
			return
		}
		if id != rootID {
			layer[id] = depth
		}
		for _, c := range children[id] {
			visit(c, depth+1)
		}
	}
	visit(rootID, 0)

	view := graphView{NodeWidth: graphNodeWidth, NodeHeight: graphNodeHeight}
	byLayer := map[int][]string{}
	maxLayer := 0
	for _, c := range commits {
		l, ok := layer[c.ID]
		if !ok {
			l = 1 // in the closure but unreachable through recorded edges
		}
		byLayer[l] = append(byLayer[l], c.ID)
		maxLayer = max(maxLayer, l)
		if c.ID != rootID {
			view.Deps = append(view.Deps, info[c.ID])
		}
	}
	slices.SortFunc(view.Deps, compareNodes)
	view.DirectCount = len(children[rootID])

	pos := map[string]svgNode{}
	widest := 0
	for l := 0; l <= maxLayer; l++ {
		ids := byLayer[l]
		slices.SortFunc(ids, func(a, b string) int { return compareNodes(info[a], info[b]) })
		widest = max(widest, len(ids))
		for i, id := range ids {
			x := graphMargin + i*(graphNodeWidth+graphGapX)
			n := svgNode{
				graphNodeInfo: info[id],
				X:             x,
				Y:             graphMargin + l*(graphNodeHeight+graphGapY),
				TextX:         x + graphNodeWidth/2,
				Root:          id == rootID,
				Layer:         l,
			}
			pos[id] = n
			view.Nodes = append(view.Nodes, n)
		}
	}
	view.Width = 2*graphMargin + max(1, widest)*graphNodeWidth + max(0, widest-1)*graphGapX
	view.Height = 2*graphMargin + (maxLayer+1)*graphNodeHeight + maxLayer*graphGapY

	for _, e := range edges {
		from, okFrom := pos[e.FromCommitID]
		to, okTo := pos[e.ToCommitID]
		if !okFrom || !okTo {
			continue
		}
		view.Edges = append(view.Edges, svgEdge{
			X1: from.X + graphNodeWidth/2, Y1: from.Y + graphNodeHeight,
			X2: to.X + graphNodeWidth/2, Y2: to.Y,
		})
	}

	expanded := map[string]bool{}
	var tree func(id string) *depTreeNode
	tree = func(id string) *depTreeNode {
		n := &depTreeNode{graphNodeInfo: info[id]}
		if expanded[id] {
			n.Repeat = len(children[id]) > 0
			return n
		}
		expanded[id] = true
		for _, c := range children[id] {
			n.Children = append(n.Children, tree(c))
		}
		return n
	}
	view.Tree = tree(rootID)
	return view
}

func compareNodes(a, b graphNodeInfo) int {
	return cmp.Or(cmp.Compare(a.Owner, b.Owner), cmp.Compare(a.Module, b.Module), cmp.Compare(a.CommitID, b.CommitID))
}
