package webui

import (
	"cmp"
	"slices"
	"strings"

	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
)

// Dependency graph SVG geometry (pixels).
const (
	graphNodeWidth    = 220
	graphNodeMaxWidth = 360
	graphNodeHeight   = 44
	graphGapX         = 28
	graphGapY         = 56
	graphMargin       = 16
)

// graphNodeKey uniquely identifies a commit in a dependency graph across the
// local registry (Registry == "") and any external upstream registries.
type graphNodeKey struct {
	Registry string
	CommitID string
}

func makeGraphNodeKey(reg, commitID string) graphNodeKey {
	return graphNodeKey{
		Registry: strings.ToLower(strings.TrimSpace(reg)),
		CommitID: commitID,
	}
}

// graphNodeInfo names the module of one graph commit.
type graphNodeInfo struct {
	Registry string // empty for local commits; upstream host for external commits
	Owner    string
	Module   string
	CommitID string
}

// External reports whether this node comes from an upstream registry.
func (n graphNodeInfo) External() bool { return n.Registry != "" }

// DisplayName returns "owner/module" for local nodes, "registry/owner/module"
// for external nodes with known owner and module names, or "registry" otherwise.
func (n graphNodeInfo) DisplayName() string {
	if n.Registry != "" {
		if n.Owner != "" && n.Module != "" {
			return n.Registry + "/" + n.Owner + "/" + n.Module
		}
		return n.Registry
	}
	return n.Owner + "/" + n.Module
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

// layoutGraph places commits (both local and cached external dependencies) in
// layers by longest path from the root (a layered DAG) and draws one edge per
// direct dependency edge between known nodes.
func layoutGraph(
	rootID string,
	commits []storage.Commit,
	external []storage.ExternalCommit,
	info map[graphNodeKey]graphNodeInfo,
	edges []registry.GraphEdge,
) graphView {
	rootKey := makeGraphNodeKey("", rootID)
	children := map[graphNodeKey][]graphNodeKey{}
	for _, e := range edges {
		from := makeGraphNodeKey(e.FromRegistry, e.FromCommitID)
		to := makeGraphNodeKey(e.ToRegistry, e.ToCommitID)
		if _, ok := info[to]; !ok {
			continue
		}
		if _, ok := info[from]; !ok {
			continue
		}
		children[from] = append(children[from], to)
	}
	for k := range children {
		slices.SortFunc(children[k], func(a, b graphNodeKey) int { return compareNodes(info[a], info[b]) })
	}

	// Longest-path layering; dependency graphs are acyclic.
	layer := map[graphNodeKey]int{rootKey: 0}
	var visit func(k graphNodeKey, depth int)
	visit = func(k graphNodeKey, depth int) {
		if d, ok := layer[k]; ok && d >= depth && k != rootKey {
			return
		}
		if k != rootKey {
			layer[k] = depth
		}
		for _, c := range children[k] {
			visit(c, depth+1)
		}
	}
	visit(rootKey, 0)

	nodeWidth := graphNodeWidth
	for _, n := range info {
		if w := len(n.DisplayName())*8 + 24; w > nodeWidth {
			nodeWidth = min(w, graphNodeMaxWidth)
		}
	}

	view := graphView{NodeWidth: nodeWidth, NodeHeight: graphNodeHeight}
	byLayer := map[int][]graphNodeKey{}
	maxLayer := 0
	addNode := func(k graphNodeKey) {
		l, ok := layer[k]
		if !ok {
			l = 1 // in the closure but unreachable through recorded edges
		}
		byLayer[l] = append(byLayer[l], k)
		maxLayer = max(maxLayer, l)
		if k != rootKey {
			view.Deps = append(view.Deps, info[k])
		}
	}
	for _, c := range commits {
		addNode(makeGraphNodeKey("", c.ID))
	}
	for _, ext := range external {
		addNode(makeGraphNodeKey(ext.Registry, ext.CommitID))
	}
	slices.SortFunc(view.Deps, compareNodes)
	view.DirectCount = len(children[rootKey])

	pos := map[graphNodeKey]svgNode{}
	widest := 0
	for l := 0; l <= maxLayer; l++ {
		keys := byLayer[l]
		slices.SortFunc(keys, func(a, b graphNodeKey) int { return compareNodes(info[a], info[b]) })
		widest = max(widest, len(keys))
		for i, k := range keys {
			x := graphMargin + i*(nodeWidth+graphGapX)
			n := svgNode{
				graphNodeInfo: info[k],
				X:             x,
				Y:             graphMargin + l*(graphNodeHeight+graphGapY),
				TextX:         x + nodeWidth/2,
				Root:          k == rootKey,
				Layer:         l,
			}
			pos[k] = n
			view.Nodes = append(view.Nodes, n)
		}
	}
	view.Width = 2*graphMargin + max(1, widest)*nodeWidth + max(0, widest-1)*graphGapX
	view.Height = 2*graphMargin + (maxLayer+1)*graphNodeHeight + maxLayer*graphGapY

	for _, e := range edges {
		from, okFrom := pos[makeGraphNodeKey(e.FromRegistry, e.FromCommitID)]
		to, okTo := pos[makeGraphNodeKey(e.ToRegistry, e.ToCommitID)]
		if !okFrom || !okTo {
			continue
		}
		view.Edges = append(view.Edges, svgEdge{
			X1: from.X + nodeWidth/2, Y1: from.Y + graphNodeHeight,
			X2: to.X + nodeWidth/2, Y2: to.Y,
		})
	}

	expanded := map[graphNodeKey]bool{}
	var tree func(k graphNodeKey) *depTreeNode
	tree = func(k graphNodeKey) *depTreeNode {
		n := &depTreeNode{graphNodeInfo: info[k]}
		if expanded[k] {
			n.Repeat = len(children[k]) > 0
			return n
		}
		expanded[k] = true
		for _, c := range children[k] {
			n.Children = append(n.Children, tree(c))
		}
		return n
	}
	view.Tree = tree(rootKey)
	return view
}

func compareNodes(a, b graphNodeInfo) int {
	return cmp.Or(
		cmp.Compare(a.Registry, b.Registry),
		cmp.Compare(a.Owner, b.Owner),
		cmp.Compare(a.Module, b.Module),
		cmp.Compare(a.CommitID, b.CommitID),
	)
}
