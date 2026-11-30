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

// V1Beta1ModuleHandler implements buf.registry.module.v1beta1.ModuleService by
// delegating to the same registry methods as the v1 ModuleHandler.
type V1Beta1ModuleHandler struct {
	modulev1beta1connect.UnimplementedModuleServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewV1Beta1ModuleHandler constructs a v1beta1 ModuleService handler backed by svc.
func NewV1Beta1ModuleHandler(svc *registry.Service, logger *slog.Logger) *V1Beta1ModuleHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &V1Beta1ModuleHandler{svc: svc, logger: logger}
}

func (h *V1Beta1ModuleHandler) GetModules(
	ctx context.Context,
	req *connect.Request[modulev1beta1.GetModulesRequest],
) (*connect.Response[modulev1beta1.GetModulesResponse], error) {
	mods, err := h.svc.GetModules(ctx, v1beta1ModuleRefsFromProto(req.Msg.GetModuleRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.GetModulesResponse{Modules: v1beta1ModulesToProto(mods)}), nil
}

func (h *V1Beta1ModuleHandler) ListModules(
	ctx context.Context,
	req *connect.Request[modulev1beta1.ListModulesRequest],
) (*connect.Response[modulev1beta1.ListModulesResponse], error) {
	in := registry.ListModulesInput{
		Owners: ownerRefsFromProto(req.Msg.GetOwnerRefs()),
		Page:   storage.Page{Size: int(req.Msg.GetPageSize()), Token: req.Msg.GetPageToken()},
	}
	switch req.Msg.GetOrder() {
	case modulev1beta1.ListModulesRequest_ORDER_UNSPECIFIED, modulev1beta1.ListModulesRequest_ORDER_CREATE_TIME_DESC:
		in.Desc = true
	case modulev1beta1.ListModulesRequest_ORDER_CREATE_TIME_ASC:
		in.Desc = false
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported order %s", req.Msg.GetOrder()))
	}
	mods, next, err := h.svc.ListModules(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.ListModulesResponse{
		NextPageToken: next,
		Modules:       v1beta1ModulesToProto(mods),
	}), nil
}

func (h *V1Beta1ModuleHandler) CreateModules(
	ctx context.Context,
	req *connect.Request[modulev1beta1.CreateModulesRequest],
) (*connect.Response[modulev1beta1.CreateModulesResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.CreateModuleInput, len(values))
	for i, v := range values {
		inputs[i] = registry.CreateModuleInput{
			Owner:            ownerRefFromProto(v.GetOwnerRef()),
			Name:             v.GetName(),
			Visibility:       storage.Visibility(v.GetVisibility()),
			Description:      v.GetDescription(),
			URL:              v.GetUrl(),
			DefaultLabelName: v.GetDefaultLabelName(),
		}
	}
	mods, err := h.svc.CreateModules(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.CreateModulesResponse{Modules: v1beta1ModulesToProto(mods)}), nil
}

func (h *V1Beta1ModuleHandler) UpdateModules(
	ctx context.Context,
	req *connect.Request[modulev1beta1.UpdateModulesRequest],
) (*connect.Response[modulev1beta1.UpdateModulesResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.UpdateModuleInput, len(values))
	for i, v := range values {
		in := registry.UpdateModuleInput{Module: v1beta1ModuleRefFromProto(v.GetModuleRef())}
		if v.HasVisibility() {
			vis := storage.Visibility(v.GetVisibility())
			in.Visibility = &vis
		}
		if v.HasState() {
			state := storage.ModuleState(v.GetState())
			in.State = &state
		}
		if v.HasDescription() {
			desc := v.GetDescription()
			in.Description = &desc
		}
		if v.HasUrl() {
			u := v.GetUrl()
			in.URL = &u
		}
		if v.HasDefaultLabelName() {
			name := v.GetDefaultLabelName()
			in.DefaultLabelName = &name
		}
		inputs[i] = in
	}
	mods, err := h.svc.UpdateModules(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.UpdateModulesResponse{Modules: v1beta1ModulesToProto(mods)}), nil
}

func (h *V1Beta1ModuleHandler) DeleteModules(
	ctx context.Context,
	req *connect.Request[modulev1beta1.DeleteModulesRequest],
) (*connect.Response[modulev1beta1.DeleteModulesResponse], error) {
	if err := h.svc.DeleteModules(ctx, v1beta1ModuleRefsFromProto(req.Msg.GetModuleRefs())); err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.DeleteModulesResponse{}), nil
}
