package connectapi

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/registry"
)

// V1Beta1GraphHandler implements buf.registry.module.v1beta1.GraphService.
type V1Beta1GraphHandler struct {
	modulev1beta1connect.UnimplementedGraphServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewV1Beta1GraphHandler constructs a v1beta1 GraphService handler backed by svc.
func NewV1Beta1GraphHandler(svc *registry.Service, logger *slog.Logger) *V1Beta1GraphHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &V1Beta1GraphHandler{svc: svc, logger: logger}
}

// GetGraph returns the dependency graph including both local commits
// (registry = public_host) and cached external dependency commits (with each
// commit's upstream registry). Requested root refs must name this registry.
func (h *V1Beta1GraphHandler) GetGraph(
	ctx context.Context,
	req *connect.Request[modulev1beta1.GetGraphRequest],
) (*connect.Response[modulev1beta1.GetGraphResponse], error) {
	digestType, err := v1beta1DigestType(req.Msg.GetDigestType())
	if err != nil {
		return nil, err
	}
	host := h.svc.PublicHost()
	refs := make([]registry.ResourceRefInput, len(req.Msg.GetResourceRefs()))
	for i, ref := range req.Msg.GetResourceRefs() {
		if !strings.EqualFold(ref.GetRegistry(), host) {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("registry %q is not this registry (%q)", ref.GetRegistry(), host))
		}
		refs[i] = v1beta1ResourceRefFromProto(ref.GetResourceRef())
	}
	g, err := h.svc.GetGraph(ctx, refs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := &modulev1beta1.Graph{
		Commits: make([]*modulev1beta1.Graph_Commit, 0, len(g.Commits)+len(g.ExternalCommits)),
		Edges:   make([]*modulev1beta1.Graph_Edge, len(g.Edges)),
	}
	for _, c := range g.Commits {
		out.Commits = append(out.Commits, &modulev1beta1.Graph_Commit{
			Commit:   v1beta1CommitToProto(c, digestType),
			Registry: host,
		})
	}
	for _, ext := range g.ExternalCommits {
		out.Commits = append(out.Commits, &modulev1beta1.Graph_Commit{
			Commit:   v1beta1ExternalCommitToProto(ext),
			Registry: ext.Registry,
		})
	}
	regOf := func(r string) string {
		if r == "" {
			return host
		}
		return r
	}
	for i, e := range g.Edges {
		out.Edges[i] = &modulev1beta1.Graph_Edge{
			FromNode: &modulev1beta1.Graph_Node{CommitId: e.FromCommitID, Registry: regOf(e.FromRegistry)},
			ToNode:   &modulev1beta1.Graph_Node{CommitId: e.ToCommitID, Registry: regOf(e.ToRegistry)},
		}
	}
	return connect.NewResponse(&modulev1beta1.GetGraphResponse{Graph: out}), nil
}
