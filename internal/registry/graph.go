package registry

import (
	"context"
	"fmt"

	"github.com/TabbyML/protobay/internal/storage"
)

// GraphEdge is a direct dependency edge between two commits of a Graph.
// Empty FromRegistry or ToRegistry denotes the local registry.
type GraphEdge struct {
	FromCommitID string
	ToCommitID   string
	FromRegistry string
	ToRegistry   string
}

// Graph is the dependency graph of a set of resolved commits (§7.3, T023).
type Graph struct {
	// Commits holds the resolved local commits (request order) followed by their
	// transitive local deps (per root, sorted by commit ID), each exactly once.
	Commits []storage.Commit
	// ExternalCommits holds deduplicated cached external commits referenced by
	// any commit in Commits, sorted by (Registry, CommitID).
	ExternalCommits []storage.ExternalCommit
	// Edges holds one edge per direct dependency (local->local, local->external,
	// and external->external) of every commit in Commits and ExternalCommits.
	Edges []GraphEdge
}

// PublicHost returns the registry host used in module names (v1beta1 `registry` fields).
func (s *Service) PublicHost() string { return s.opts.PublicHost }

// GetGraph resolves each ref to a commit and returns the graph of those commits
// and their transitive dependencies. Read access is checked for the referenced
// resources and for the module of every transitive dependency commit, so a
// readable module cannot expose commits of a dependency the caller cannot read.
func (s *Service) GetGraph(ctx context.Context, refs []ResourceRefInput) (Graph, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return Graph{}, err
	}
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
				if err := s.checkModuleReadNotFound(ctx, m); err != nil {
					return Graph{}, fmt.Errorf("dep commit %s: %w", c.ID, err)
				}
				readableModuleIDs[c.ModuleID] = struct{}{}
			}
			add(c)
		}
	}
	seenEdges := make(map[GraphEdge]struct{})
	addEdge := func(e GraphEdge) {
		if _, ok := seenEdges[e]; ok {
			return
		}
		seenEdges[e] = struct{}{}
		g.Edges = append(g.Edges, e)
	}

	extByKey := make(map[externalCommitKey]storage.ExternalCommit)
	extDepsByKey := make(map[externalCommitKey][]storage.ExternalDep)
	var loadExt func(reg, commitID string) error
	loadExt = func(reg, commitID string) error {
		k := externalCommitKey{registry: normalizeRegistry(reg), commitID: commitID}
		if _, ok := extByKey[k]; ok {
			return nil
		}
		ec, _, deps, err := s.meta.GetExternalCommit(ctx, k.registry, k.commitID)
		if err != nil {
			return fmt.Errorf("external dep commit %s: %w", k, err)
		}
		extByKey[k] = ec
		extDepsByKey[k] = deps
		for _, td := range deps {
			if err := loadExt(td.Registry, td.CommitID); err != nil {
				return err
			}
		}
		return nil
	}

	for _, c := range g.Commits {
		for _, dep := range c.Deps {
			if dep.Direct {
				addEdge(GraphEdge{FromCommitID: c.ID, ToCommitID: dep.CommitID})
			}
		}
		extDeps, err := s.meta.ListCommitExternalDeps(ctx, c.ID)
		if err != nil {
			return Graph{}, fmt.Errorf("external deps of commit %s: %w", c.ID, err)
		}
		for _, ed := range extDeps {
			if err := loadExt(ed.Registry, ed.CommitID); err != nil {
				return Graph{}, err
			}
			if ed.Direct {
				addEdge(GraphEdge{
					FromCommitID: c.ID,
					ToCommitID:   ed.CommitID,
					ToRegistry:   normalizeRegistry(ed.Registry),
				})
			}
		}
	}

	if len(extByKey) > 0 {
		keys := sortedExtKeys(extByKey)
		g.ExternalCommits = make([]storage.ExternalCommit, 0, len(keys))
		for _, k := range keys {
			g.ExternalCommits = append(g.ExternalCommits, extByKey[k])
			for _, td := range extDepsByKey[k] {
				if td.Direct {
					addEdge(GraphEdge{
						FromRegistry: k.registry,
						FromCommitID: k.commitID,
						ToRegistry:   normalizeRegistry(td.Registry),
						ToCommitID:   td.CommitID,
					})
				}
			}
		}
	}
	return g, nil
}
