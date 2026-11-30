package connectapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

const (
	defaultOrganizationPageSize = 10
	maxOrganizationPageSize     = 250
)

// OrganizationHandler implements buf.registry.owner.v1.OrganizationService.
// Organization settings RPCs are left Unimplemented.
type OrganizationHandler struct {
	ownerv1connect.UnimplementedOrganizationServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewOrganizationHandler constructs an OrganizationService handler backed by svc.
func NewOrganizationHandler(svc *registry.Service, logger *slog.Logger) *OrganizationHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &OrganizationHandler{svc: svc, logger: logger}
}

func organizationRefsFromProto(refs []*ownerv1.OrganizationRef) []registry.OwnerRefInput {
	out := make([]registry.OwnerRefInput, len(refs))
	for i, ref := range refs {
		out[i] = organizationRefFromProto(ref)
	}
	return out
}

func organizationRefFromProto(ref *ownerv1.OrganizationRef) registry.OwnerRefInput {
	switch {
	case ref == nil:
		return registry.OwnerRefInput{}
	case ref.HasId():
		return registry.OwnerRefInput{ID: ref.GetId()}
	default:
		return registry.OwnerRefInput{Name: ref.GetName()}
	}
}

func invalidArgument(msg string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(msg))
}

func (h *OrganizationHandler) GetOrganizations(
	ctx context.Context,
	req *connect.Request[ownerv1.GetOrganizationsRequest],
) (*connect.Response[ownerv1.GetOrganizationsResponse], error) {
	orgs, err := h.svc.GetOrganizations(ctx, organizationRefsFromProto(req.Msg.GetOrganizationRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&ownerv1.GetOrganizationsResponse{Organizations: organizationsToProto(orgs)}), nil
}

func (h *OrganizationHandler) ListOrganizations(
	ctx context.Context,
	req *connect.Request[ownerv1.ListOrganizationsRequest],
) (*connect.Response[ownerv1.ListOrganizationsResponse], error) {
	size := int(req.Msg.GetPageSize())
	if size == 0 {
		size = defaultOrganizationPageSize
	}
	size = min(size, maxOrganizationPageSize)
	in := registry.ListOrganizationsInput{
		NameQuery: req.Msg.GetNameQuery(),
		Page:      storage.Page{Size: size, Token: req.Msg.GetPageToken()},
	}
	for _, ref := range req.Msg.GetUserRefs() {
		if ref.HasId() {
			in.UserRefs = append(in.UserRefs, registry.OwnerRefInput{ID: ref.GetId()})
		} else {
			in.UserRefs = append(in.UserRefs, registry.OwnerRefInput{Name: ref.GetName()})
		}
	}
	switch req.Msg.GetOrder() {
	case ownerv1.ListOrganizationsRequest_ORDER_UNSPECIFIED, ownerv1.ListOrganizationsRequest_ORDER_CREATE_TIME_DESC:
		in.Desc = true
	case ownerv1.ListOrganizationsRequest_ORDER_CREATE_TIME_ASC:
		in.Desc = false
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("unsupported order %s: only create_time ordering is supported", req.Msg.GetOrder()))
	}
	orgs, next, err := h.svc.ListOrganizations(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&ownerv1.ListOrganizationsResponse{
		NextPageToken: next,
		Organizations: organizationsToProto(orgs),
	}), nil
}

func (h *OrganizationHandler) CreateOrganizations(
	ctx context.Context,
	req *connect.Request[ownerv1.CreateOrganizationsRequest],
) (*connect.Response[ownerv1.CreateOrganizationsResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.CreateOrganizationInput, len(values))
	for i, v := range values {
		if v.GetUrl() != "" {
			return nil, invalidArgument("organization url is not supported")
		}
		switch v.GetVerificationStatus() {
		case ownerv1.OrganizationVerificationStatus_ORGANIZATION_VERIFICATION_STATUS_UNSPECIFIED,
			ownerv1.OrganizationVerificationStatus_ORGANIZATION_VERIFICATION_STATUS_UNVERIFIED:
		default:
			return nil, invalidArgument("organization verification_status must be unverified")
		}
		switch v.GetVisibility() {
		case ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_UNSPECIFIED,
			ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_PUBLIC:
		default:
			return nil, invalidArgument("only public organizations are supported")
		}
		inputs[i] = registry.CreateOrganizationInput{Name: v.GetName(), Description: v.GetDescription()}
	}
	orgs, err := h.svc.CreateOrganizations(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&ownerv1.CreateOrganizationsResponse{Organizations: organizationsToProto(orgs)}), nil
}

func (h *OrganizationHandler) UpdateOrganizations(
	ctx context.Context,
	req *connect.Request[ownerv1.UpdateOrganizationsRequest],
) (*connect.Response[ownerv1.UpdateOrganizationsResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.UpdateOrganizationInput, len(values))
	for i, v := range values {
		if v.GetUrl() != "" {
			return nil, invalidArgument("organization url is not supported")
		}
		switch v.GetVerificationStatus() {
		case ownerv1.OrganizationVerificationStatus_ORGANIZATION_VERIFICATION_STATUS_UNSPECIFIED,
			ownerv1.OrganizationVerificationStatus_ORGANIZATION_VERIFICATION_STATUS_UNVERIFIED:
		default:
			return nil, invalidArgument("organization verification_status cannot be changed")
		}
		switch v.GetVisibility() {
		case ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_UNSPECIFIED,
			ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_PUBLIC:
		default:
			return nil, invalidArgument("only public organizations are supported")
		}
		in := registry.UpdateOrganizationInput{Ref: organizationRefFromProto(v.GetOrganizationRef())}
		if v.HasDescription() {
			desc := v.GetDescription()
			in.Description = &desc
		}
		inputs[i] = in
	}
	orgs, err := h.svc.UpdateOrganizations(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&ownerv1.UpdateOrganizationsResponse{Organizations: organizationsToProto(orgs)}), nil
}

func (h *OrganizationHandler) DeleteOrganizations(
	ctx context.Context,
	req *connect.Request[ownerv1.DeleteOrganizationsRequest],
) (*connect.Response[ownerv1.DeleteOrganizationsResponse], error) {
	if err := h.svc.DeleteOrganizations(ctx, organizationRefsFromProto(req.Msg.GetOrganizationRefs())); err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&ownerv1.DeleteOrganizationsResponse{}), nil
}
