package connectapi

import (
	"context"
	"fmt"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// V1Beta1CommitHandler implements buf.registry.module.v1beta1.CommitService.
type V1Beta1CommitHandler struct {
	modulev1beta1connect.UnimplementedCommitServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewV1Beta1CommitHandler constructs a v1beta1 CommitService handler backed by svc.
func NewV1Beta1CommitHandler(svc *registry.Service, logger *slog.Logger) *V1Beta1CommitHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &V1Beta1CommitHandler{svc: svc, logger: logger}
}

func (h *V1Beta1CommitHandler) GetCommits(
	ctx context.Context,
	req *connect.Request[modulev1beta1.GetCommitsRequest],
) (*connect.Response[modulev1beta1.GetCommitsResponse], error) {
	digestType, err := v1beta1DigestType(req.Msg.GetDigestType())
	if err != nil {
		return nil, err
	}
	commits, err := h.svc.GetCommits(ctx, v1beta1ResourceRefsFromProto(req.Msg.GetResourceRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.GetCommitsResponse{Commits: v1beta1CommitsToProto(commits, digestType)}), nil
}

func (h *V1Beta1CommitHandler) ListCommits(
	ctx context.Context,
	req *connect.Request[modulev1beta1.ListCommitsRequest],
) (*connect.Response[modulev1beta1.ListCommitsResponse], error) {
	digestType, err := v1beta1DigestType(req.Msg.GetDigestType())
	if err != nil {
		return nil, err
	}
	in := registry.ListCommitsInput{
		Resource: v1beta1ResourceRefFromProto(req.Msg.GetResourceRef()),
		Page:     storage.Page{Size: int(req.Msg.GetPageSize()), Token: req.Msg.GetPageToken()},
		IDQuery:  req.Msg.GetIdQuery(),
	}
	switch req.Msg.GetOrder() {
	case modulev1beta1.ListCommitsRequest_ORDER_UNSPECIFIED, modulev1beta1.ListCommitsRequest_ORDER_CREATE_TIME_DESC:
		in.Desc = true
	case modulev1beta1.ListCommitsRequest_ORDER_CREATE_TIME_ASC:
		in.Desc = false
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported order %s", req.Msg.GetOrder()))
	}
	commits, next, err := h.svc.ListCommits(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.ListCommitsResponse{
		NextPageToken: next,
		Commits:       v1beta1CommitsToProto(commits, digestType),
	}), nil
}
