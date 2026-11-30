package connectapi

import (
	"context"
	"fmt"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// CommitHandler implements buf.registry.module.v1.CommitService.
type CommitHandler struct {
	modulev1connect.UnimplementedCommitServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewCommitHandler constructs a v1 CommitService handler backed by svc.
func NewCommitHandler(svc *registry.Service, logger *slog.Logger) *CommitHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &CommitHandler{svc: svc, logger: logger}
}

func (h *CommitHandler) GetCommits(
	ctx context.Context,
	req *connect.Request[modulev1.GetCommitsRequest],
) (*connect.Response[modulev1.GetCommitsResponse], error) {
	commits, err := h.svc.GetCommits(ctx, resourceRefsFromProto(req.Msg.GetResourceRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.GetCommitsResponse{Commits: commitsToProto(commits)}), nil
}

func (h *CommitHandler) ListCommits(
	ctx context.Context,
	req *connect.Request[modulev1.ListCommitsRequest],
) (*connect.Response[modulev1.ListCommitsResponse], error) {
	in := registry.ListCommitsInput{
		Resource: resourceRefFromProto(req.Msg.GetResourceRef()),
		Page:     storage.Page{Size: int(req.Msg.GetPageSize()), Token: req.Msg.GetPageToken()},
		IDQuery:  req.Msg.GetIdQuery(),
	}
	switch req.Msg.GetOrder() {
	case modulev1.ListCommitsRequest_ORDER_UNSPECIFIED, modulev1.ListCommitsRequest_ORDER_CREATE_TIME_DESC:
		in.Desc = true
	case modulev1.ListCommitsRequest_ORDER_CREATE_TIME_ASC:
		in.Desc = false
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported order %s", req.Msg.GetOrder()))
	}
	commits, next, err := h.svc.ListCommits(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.ListCommitsResponse{
		NextPageToken: next,
		Commits:       commitsToProto(commits),
	}), nil
}

func commitsToProto(commits []storage.Commit) []*modulev1.Commit {
	out := make([]*modulev1.Commit, len(commits))
	for i, c := range commits {
		out[i] = commitToProto(c)
	}
	return out
}
