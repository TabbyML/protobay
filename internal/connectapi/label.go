package connectapi

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
)

// LabelHandler implements buf.registry.module.v1.LabelService.
//
// Policy checks are not implemented, so every commit reports
// COMMIT_CHECK_STATUS_DISABLED and commit_check_statuses filters that exclude
// DISABLED match nothing.
type LabelHandler struct {
	modulev1connect.UnimplementedLabelServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewLabelHandler constructs a v1 LabelService handler backed by svc.
func NewLabelHandler(svc *registry.Service, logger *slog.Logger) *LabelHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &LabelHandler{svc: svc, logger: logger}
}

func (h *LabelHandler) GetLabels(
	ctx context.Context,
	req *connect.Request[modulev1.GetLabelsRequest],
) (*connect.Response[modulev1.GetLabelsResponse], error) {
	labels, err := h.svc.GetLabels(ctx, labelRefsFromProto(req.Msg.GetLabelRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.GetLabelsResponse{Labels: labelsToProto(labels)}), nil
}

func (h *LabelHandler) ListLabels(
	ctx context.Context,
	req *connect.Request[modulev1.ListLabelsRequest],
) (*connect.Response[modulev1.ListLabelsResponse], error) {
	in, err := listLabelsInput(
		resourceRefFromProto(req.Msg.GetResourceRef()),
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
		return connect.NewResponse(&modulev1.ListLabelsResponse{}), nil
	}
	return connect.NewResponse(&modulev1.ListLabelsResponse{NextPageToken: next, Labels: labelsToProto(labels)}), nil
}

func (h *LabelHandler) ListLabelHistory(
	ctx context.Context,
	req *connect.Request[modulev1.ListLabelHistoryRequest],
) (*connect.Response[modulev1.ListLabelHistoryResponse], error) {
	in, err := listLabelHistoryInput(
		labelRefFromProto(req.Msg.GetLabelRef()),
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
	if len(statuses) > 0 && !slices.Contains(statuses, modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED) {
		return connect.NewResponse(&modulev1.ListLabelHistoryResponse{}), nil
	}
	out := make([]*modulev1.ListLabelHistoryResponse_Value, len(values))
	for i, v := range values {
		out[i] = &modulev1.ListLabelHistoryResponse_Value{
			Commit: commitToProto(v.Commit),
			CommitCheckState: &modulev1.CommitCheckState{
				Status:     modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED,
				UpdateTime: timeToProto(v.Entry.CreateTime),
			},
		}
	}
	return connect.NewResponse(&modulev1.ListLabelHistoryResponse{NextPageToken: next, Values: out}), nil
}

func (h *LabelHandler) CreateOrUpdateLabels(
	ctx context.Context,
	req *connect.Request[modulev1.CreateOrUpdateLabelsRequest],
) (*connect.Response[modulev1.CreateOrUpdateLabelsResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.CreateOrUpdateLabelInput, len(values))
	for i, v := range values {
		inputs[i] = registry.CreateOrUpdateLabelInput{Label: labelRefFromProto(v.GetLabelRef()), CommitID: v.GetCommitId()}
	}
	labels, err := h.svc.CreateOrUpdateLabels(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.CreateOrUpdateLabelsResponse{Labels: labelsToProto(labels)}), nil
}

func (h *LabelHandler) ArchiveLabels(
	ctx context.Context,
	req *connect.Request[modulev1.ArchiveLabelsRequest],
) (*connect.Response[modulev1.ArchiveLabelsResponse], error) {
	if err := h.svc.ArchiveLabels(ctx, labelRefsFromProto(req.Msg.GetLabelRefs())); err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.ArchiveLabelsResponse{}), nil
}

func (h *LabelHandler) UnarchiveLabels(
	ctx context.Context,
	req *connect.Request[modulev1.UnarchiveLabelsRequest],
) (*connect.Response[modulev1.UnarchiveLabelsResponse], error) {
	if err := h.svc.UnarchiveLabels(ctx, labelRefsFromProto(req.Msg.GetLabelRefs())); err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.UnarchiveLabelsResponse{}), nil
}

// listLabelsInput builds a ListLabelsInput from request fields shared by v1 and
// v1beta1. order and archiveFilter are the (identically numbered) enum values.
func listLabelsInput(ref registry.ResourceRefInput, pageSize uint32, pageToken, nameQuery string, order, archiveFilter int32) (registry.ListLabelsInput, error) {
	in := registry.ListLabelsInput{
		Resource:  ref,
		Page:      storage.Page{Size: int(pageSize), Token: pageToken},
		NameQuery: nameQuery,
	}
	switch modulev1.ListLabelsRequest_Order(order) {
	case modulev1.ListLabelsRequest_ORDER_UNSPECIFIED, modulev1.ListLabelsRequest_ORDER_CREATE_TIME_DESC:
		in.OrderBy = storage.LabelOrderByCreateTime
		in.Desc = true
	case modulev1.ListLabelsRequest_ORDER_CREATE_TIME_ASC:
		in.OrderBy = storage.LabelOrderByCreateTime
		in.Desc = false
	case modulev1.ListLabelsRequest_ORDER_UPDATE_TIME_DESC:
		in.OrderBy = storage.LabelOrderByUpdateTime
		in.Desc = true
	case modulev1.ListLabelsRequest_ORDER_UPDATE_TIME_ASC:
		in.OrderBy = storage.LabelOrderByUpdateTime
		in.Desc = false
	default:
		return in, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported order %s", modulev1.ListLabelsRequest_Order(order)))
	}
	switch modulev1.ListLabelsRequest_ArchiveFilter(archiveFilter) {
	case modulev1.ListLabelsRequest_ARCHIVE_FILTER_UNSPECIFIED, modulev1.ListLabelsRequest_ARCHIVE_FILTER_UNARCHIVED_ONLY:
		in.ArchiveFilter = registry.LabelArchiveFilterUnarchivedOnly
	case modulev1.ListLabelsRequest_ARCHIVE_FILTER_ARCHIVED_ONLY:
		in.ArchiveFilter = registry.LabelArchiveFilterArchivedOnly
	case modulev1.ListLabelsRequest_ARCHIVE_FILTER_ALL:
		in.ArchiveFilter = registry.LabelArchiveFilterAll
	default:
		return in, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported archive filter %d", archiveFilter))
	}
	return in, nil
}

// labelCheckStatusFilter reports whether labels (whose commits are always
// DISABLED) match the ListLabels commit_check_statuses filter. Filtering on
// PENDING or REJECTED is InvalidArgument as labels never point to such commits.
func labelCheckStatusFilter[S ~int32](statuses []S) (bool, error) {
	if len(statuses) == 0 {
		return true, nil
	}
	match := false
	for _, st := range statuses {
		switch modulev1.CommitCheckStatus(st) {
		case modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_PENDING, modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_REJECTED:
			return false, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("labels never point to commits with check status %s", modulev1.CommitCheckStatus(st)))
		case modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED:
			match = true
		}
	}
	return match, nil
}

// listLabelHistoryInput builds a ListLabelHistoryInput from request fields shared by v1 and v1beta1.
func listLabelHistoryInput(ref registry.ModuleLabelRefInput, pageSize uint32, pageToken string, order int32, startCommitID string, onlyChanged bool) (registry.ListLabelHistoryInput, error) {
	in := registry.ListLabelHistoryInput{
		Label:                         ref,
		Page:                          storage.Page{Size: int(pageSize), Token: pageToken},
		StartCommitID:                 startCommitID,
		OnlyCommitsWithChangedDigests: onlyChanged,
	}
	switch modulev1.ListLabelHistoryRequest_Order(order) {
	case modulev1.ListLabelHistoryRequest_ORDER_UNSPECIFIED, modulev1.ListLabelHistoryRequest_ORDER_DESC:
		in.Desc = true
	case modulev1.ListLabelHistoryRequest_ORDER_ASC:
		in.Desc = false
	default:
		return in, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported order %d", order))
	}
	return in, nil
}

// labelRefFromProto converts a v1 LabelRef; an unset ref yields an empty input
// that the registry rejects as InvalidArgument.
func labelRefFromProto(ref *modulev1.LabelRef) registry.ModuleLabelRefInput {
	if ref == nil {
		return registry.ModuleLabelRefInput{}
	}
	if ref.HasId() {
		return registry.ModuleLabelRefInput{ID: ref.GetId()}
	}
	name := ref.GetName()
	return registry.ModuleLabelRefInput{Owner: name.GetOwner(), Module: name.GetModule(), Label: name.GetLabel()}
}

func labelRefsFromProto(refs []*modulev1.LabelRef) []registry.ModuleLabelRefInput {
	out := make([]registry.ModuleLabelRefInput, len(refs))
	for i, ref := range refs {
		out[i] = labelRefFromProto(ref)
	}
	return out
}

func labelToProto(l storage.Label) *modulev1.Label {
	out := &modulev1.Label{
		Id:              l.ID,
		CreateTime:      timeToProto(l.CreateTime),
		UpdateTime:      timeToProto(l.UpdateTime),
		Name:            l.Name,
		OwnerId:         l.OwnerID,
		ModuleId:        l.ModuleID,
		CommitId:        l.CommitID,
		UpdatedByUserId: l.UpdatedByUserID,
		CommitCheckState: &modulev1.CommitCheckState{
			Status:     modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED,
			UpdateTime: timeToProto(l.UpdateTime),
		},
	}
	if l.ArchiveTime != nil {
		out.ArchiveTime = timeToProto(*l.ArchiveTime)
	}
	return out
}

func labelsToProto(labels []storage.Label) []*modulev1.Label {
	out := make([]*modulev1.Label, len(labels))
	for i, l := range labels {
		out[i] = labelToProto(l)
	}
	return out
}
