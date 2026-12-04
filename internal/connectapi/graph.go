package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/registry"
)

// GraphHandler implements buf.registry.module.v1.GraphService.
type GraphHandler struct {
	modulev1connect.UnimplementedGraphServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewGraphHandler constructs a v1 GraphService handler backed by svc.
func NewGraphHandler(svc *registry.Service, logger *slog.Logger) *GraphHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &GraphHandler{svc: svc, logger: logger}
}

// GetGraph returns the dependency graph with B5 digests. External commits are
// reported in registry_commit_ids alongside edges referencing them.
func (h *GraphHandler) GetGraph(
	ctx context.Context,
	req *connect.Request[modulev1.GetGraphRequest],
) (*connect.Response[modulev1.GetGraphResponse], error) {
	g, err := h.svc.GetGraph(ctx, resourceRefsFromProto(req.Msg.GetResourceRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := &modulev1.Graph{
		Commits: make([]*modulev1.Commit, 0, len(g.Commits)+len(g.ExternalCommits)),
		Edges:   make([]*modulev1.Graph_Edge, len(g.Edges)),
	}
	for _, c := range g.Commits {
		out.Commits = append(out.Commits, commitToProto(c))
	}
	if len(g.ExternalCommits) > 0 {
		out.RegistryCommitIds = make([]*modulev1.Graph_RegistryCommitID, len(g.ExternalCommits))
		for i, ext := range g.ExternalCommits {
			out.Commits = append(out.Commits, externalCommitToProto(ext))
			out.RegistryCommitIds[i] = &modulev1.Graph_RegistryCommitID{
				CommitId: ext.CommitID,
				Registry: ext.Registry,
			}
		}
	}
	for i, e := range g.Edges {
		out.Edges[i] = &modulev1.Graph_Edge{
			FromNode: &modulev1.Graph_Node{CommitId: e.FromCommitID},
			ToNode:   &modulev1.Graph_Node{CommitId: e.ToCommitID},
		}
	}
	return connect.NewResponse(&modulev1.GetGraphResponse{Graph: out}), nil
}
