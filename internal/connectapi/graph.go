package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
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

// GetGraph returns the dependency graph with B5 digests. registry_commit_ids is
// left empty: all commits are local to this registry.
func (h *GraphHandler) GetGraph(
	ctx context.Context,
	req *connect.Request[modulev1.GetGraphRequest],
) (*connect.Response[modulev1.GetGraphResponse], error) {
	g, err := h.svc.GetGraph(ctx, resourceRefsFromProto(req.Msg.GetResourceRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := &modulev1.Graph{
		Commits: commitsToProto(g.Commits),
		Edges:   make([]*modulev1.Graph_Edge, len(g.Edges)),
	}
	for i, e := range g.Edges {
		out.Edges[i] = &modulev1.Graph_Edge{
			FromNode: &modulev1.Graph_Node{CommitId: e.FromCommitID},
			ToNode:   &modulev1.Graph_Node{CommitId: e.ToCommitID},
		}
	}
	return connect.NewResponse(&modulev1.GetGraphResponse{Graph: out}), nil
}
