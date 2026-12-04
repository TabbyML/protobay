package registry

import (
	"context"
	"strings"

	"github.com/TabbyML/protobay/internal/storage"
)

// ListCommitsInput filters and pages ListCommits.
type ListCommitsInput struct {
	Resource ResourceRefInput
	Page     storage.Page
	Desc     bool   // order by create_time descending
	IDQuery  string // optional case-insensitive commit-id prefix (dashes ignored)
}

// GetCommits resolves each ref to its commit (CommitService.GetCommits) in request order.
func (s *Service) GetCommits(ctx context.Context, refs []ResourceRefInput) ([]storage.Commit, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, invalidArgumentf("at least one resource ref is required")
	}
	out := make([]storage.Commit, 0, len(refs))
	for _, ref := range refs {
		c, err := s.ResolveCommit(ctx, ref)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// ListCommits lists commits for a resource: all commits of a module, or the
// single commit a label or commit ref points at.
func (s *Service) ListCommits(ctx context.Context, in ListCommitsInput) ([]storage.Commit, string, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, "", err
	}
	if err := validatePageToken(in.Page.Token); err != nil {
		return nil, "", err
	}
	res, err := s.ResolveResource(ctx, in.Resource)
	if err != nil {
		return nil, "", err
	}
	idQuery := strings.ToLower(strings.ReplaceAll(in.IDQuery, "-", ""))
	if res.Kind == ResourceKindModule {
		return s.meta.ListCommits(ctx, storage.ListCommitsQuery{
			ModuleID: res.Module.ID,
			Page:     in.Page,
			Desc:     in.Desc,
			IDQuery:  idQuery,
		})
	}
	c, err := s.resourceCommit(ctx, res)
	if err != nil {
		return nil, "", err
	}
	if in.Page.Token != "" || !strings.HasPrefix(c.ID, idQuery) {
		return nil, "", nil
	}
	return []storage.Commit{c}, "", nil
}
