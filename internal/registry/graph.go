package registry

import (
	"context"
	"fmt"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

// GraphEdge is a direct dependency edge between two commits of a Graph.
type GraphEdge struct {
	FromCommitID string
	ToCommitID   string
}

// Graph is the dependency graph of a set of resolved commits (§7.3).
type Graph struct {
	// Commits holds the resolved commits (request order) followed by their
	// transitive deps (per root, sorted by commit ID), each exactly once.
	Commits []storage.Commit
	// Edges holds one edge per direct dependency of every commit in Commits.
	Edges []GraphEdge
}

// PublicHost returns the registry host used in module names (v1beta1 `registry` fields).
func (s *Service) PublicHost() string { return s.opts.PublicHost }

// GetGraph resolves each ref to a commit and returns the graph of those commits
// and their transitive dependencies. Read access is checked for the referenced
// resources and for the module of every transitive dependency commit, so a
// readable module cannot expose commits of a dependency the caller cannot read.
func (s *Service) GetGraph(ctx context.Context, refs []ResourceRefInput) (Graph, error) {
	if len(refs) == 0 {
		return Graph{}, invalidArgumentf("at least one resource ref is required")
	}
	var (
		g     Graph
		seen  = make(map[string]struct{})
		roots []storage.Commit
		// readableModuleIDs caches modules whose read access was already checked.
		readableModuleIDs = make(map[string]struct{})
	)
	add := func(c storage.Commit) {
		if _, ok := seen[c.ID]; ok {
			return
		}
		seen[c.ID] = struct{}{}
		g.Commits = append(g.Commits, c)
	}
	for _, ref := range refs {
		c, err := s.ResolveCommit(ctx, ref)
		if err != nil {
			return Graph{}, err
		}
		readableModuleIDs[c.ModuleID] = struct{}{}
		roots = append(roots, c)
		add(c)
	}
	for _, root := range roots {
		for _, dep := range root.Deps {
			if _, ok := seen[dep.CommitID]; ok {
				continue
			}
			c, err := s.meta.GetCommit(ctx, dep.CommitID)
			if err != nil {
				return Graph{}, fmt.Errorf("dep commit %s: %w", dep.CommitID, err)
			}
			if _, ok := readableModuleIDs[c.ModuleID]; !ok {
				m, err := s.meta.GetModuleByID(ctx, c.ModuleID)
				if err != nil {
					return Graph{}, fmt.Errorf("module of dep commit %s: %w", c.ID, err)
				}
				if err := s.CheckModuleRead(ctx, m); err != nil {
					return Graph{}, err
				}
				readableModuleIDs[c.ModuleID] = struct{}{}
			}
			add(c)
		}
	}
	for _, c := range g.Commits {
		for _, dep := range c.Deps {
			if dep.Direct {
				g.Edges = append(g.Edges, GraphEdge{FromCommitID: c.ID, ToCommitID: dep.CommitID})
			}
		}
	}
	return g, nil
}
