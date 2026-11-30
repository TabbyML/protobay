package connectapi

import (
	"context"
	"log/slog"
	"slices"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
)

// V1Beta1LabelHandler implements buf.registry.module.v1beta1.LabelService with
// the same semantics as the v1 LabelHandler.
type V1Beta1LabelHandler struct {
	modulev1beta1connect.UnimplementedLabelServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewV1Beta1LabelHandler constructs a v1beta1 LabelService handler backed by svc.
func NewV1Beta1LabelHandler(svc *registry.Service, logger *slog.Logger) *V1Beta1LabelHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &V1Beta1LabelHandler{svc: svc, logger: logger}
}

func (h *V1Beta1LabelHandler) GetLabels(
	ctx context.Context,
	req *connect.Request[modulev1beta1.GetLabelsRequest],
) (*connect.Response[modulev1beta1.GetLabelsResponse], error) {
	labels, err := h.svc.GetLabels(ctx, v1beta1LabelRefsFromProto(req.Msg.GetLabelRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.GetLabelsResponse{Labels: v1beta1LabelsToProto(labels)}), nil
}

func (h *V1Beta1LabelHandler) ListLabels(
	ctx context.Context,
	req *connect.Request[modulev1beta1.ListLabelsRequest],
) (*connect.Response[modulev1beta1.ListLabelsResponse], error) {
	in, err := listLabelsInput(
		v1beta1ResourceRefFromProto(req.Msg.GetResourceRef()),
		req.Msg.GetPageSize(), req.Msg.GetPageToken(), req.Msg.GetNameQuery(),
		int32(req.Msg.GetOrder()), int32(req.Msg.GetArchiveFilter()),
	)
	if err != nil {
		return nil, err
	}
	matchStatus, err := labelCheckStatusFilter(req.Msg.GetCommitCheckStatuses())
	if err != nil {
		return nil, err
	}
	labels, next, err := h.svc.ListLabels(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	if !matchStatus {
		return connect.NewResponse(&modulev1beta1.ListLabelsResponse{}), nil
	}
	return connect.NewResponse(&modulev1beta1.ListLabelsResponse{NextPageToken: next, Labels: v1beta1LabelsToProto(labels)}), nil
}

func (h *V1Beta1LabelHandler) ListLabelHistory(
	ctx context.Context,
	req *connect.Request[modulev1beta1.ListLabelHistoryRequest],
) (*connect.Response[modulev1beta1.ListLabelHistoryResponse], error) {
	digestType, err := v1beta1DigestType(req.Msg.GetDigestType())
	if err != nil {
		return nil, err
	}
	in, err := listLabelHistoryInput(
		v1beta1LabelRefFromProto(req.Msg.GetLabelRef()),
		req.Msg.GetPageSize(), req.Msg.GetPageToken(), int32(req.Msg.GetOrder()),
		req.Msg.GetStartCommitId(), req.Msg.GetOnlyCommitsWithChangedDigests(),
	)
	if err != nil {
		return nil, err
	}
	values, next, err := h.svc.ListLabelHistory(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	statuses := req.Msg.GetCommitCheckStatuses()
	if len(statuses) > 0 && !slices.Contains(statuses, modulev1beta1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED) {
		return connect.NewResponse(&modulev1beta1.ListLabelHistoryResponse{}), nil
	}
	out := make([]*modulev1beta1.ListLabelHistoryResponse_Value, len(values))
	for i, v := range values {
		out[i] = &modulev1beta1.ListLabelHistoryResponse_Value{
			Commit: v1beta1CommitToProto(v.Commit, digestType),
			CommitCheckState: &modulev1beta1.CommitCheckState{
				Status:     modulev1beta1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED,
				UpdateTime: timeToProto(v.Entry.CreateTime),
			},
		}
	}
	return connect.NewResponse(&modulev1beta1.ListLabelHistoryResponse{NextPageToken: next, Values: out}), nil
}

func (h *V1Beta1LabelHandler) CreateOrUpdateLabels(
	ctx context.Context,
	req *connect.Request[modulev1beta1.CreateOrUpdateLabelsRequest],
) (*connect.Response[modulev1beta1.CreateOrUpdateLabelsResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.CreateOrUpdateLabelInput, len(values))
	for i, v := range values {
		inputs[i] = registry.CreateOrUpdateLabelInput{Label: v1beta1LabelRefFromProto(v.GetLabelRef()), CommitID: v.GetCommitId()}
	}
	labels, err := h.svc.CreateOrUpdateLabels(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.CreateOrUpdateLabelsResponse{Labels: v1beta1LabelsToProto(labels)}), nil
}

func (h *V1Beta1LabelHandler) ArchiveLabels(
	ctx context.Context,
	req *connect.Request[modulev1beta1.ArchiveLabelsRequest],
) (*connect.Response[modulev1beta1.ArchiveLabelsResponse], error) {
	if err := h.svc.ArchiveLabels(ctx, v1beta1LabelRefsFromProto(req.Msg.GetLabelRefs())); err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.ArchiveLabelsResponse{}), nil
}

func (h *V1Beta1LabelHandler) UnarchiveLabels(
	ctx context.Context,
	req *connect.Request[modulev1beta1.UnarchiveLabelsRequest],
) (*connect.Response[modulev1beta1.UnarchiveLabelsResponse], error) {
	if err := h.svc.UnarchiveLabels(ctx, v1beta1LabelRefsFromProto(req.Msg.GetLabelRefs())); err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.UnarchiveLabelsResponse{}), nil
}
