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

// ModuleHandler implements buf.registry.module.v1.ModuleService.
type ModuleHandler struct {
	modulev1connect.UnimplementedModuleServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewModuleHandler constructs a v1 ModuleService handler backed by svc.
func NewModuleHandler(svc *registry.Service, logger *slog.Logger) *ModuleHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ModuleHandler{svc: svc, logger: logger}
}

func (h *ModuleHandler) GetModules(
	ctx context.Context,
	req *connect.Request[modulev1.GetModulesRequest],
) (*connect.Response[modulev1.GetModulesResponse], error) {
	mods, err := h.svc.GetModules(ctx, moduleRefsFromProto(req.Msg.GetModuleRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.GetModulesResponse{Modules: modulesToProto(mods)}), nil
}

func (h *ModuleHandler) ListModules(
	ctx context.Context,
	req *connect.Request[modulev1.ListModulesRequest],
) (*connect.Response[modulev1.ListModulesResponse], error) {
	in := registry.ListModulesInput{
		Owners: ownerRefsFromProto(req.Msg.GetOwnerRefs()),
		Page:   storage.Page{Size: int(req.Msg.GetPageSize()), Token: req.Msg.GetPageToken()},
	}
	switch req.Msg.GetOrder() {
	case modulev1.ListModulesRequest_ORDER_UNSPECIFIED, modulev1.ListModulesRequest_ORDER_CREATE_TIME_DESC:
		in.Desc = true
	case modulev1.ListModulesRequest_ORDER_CREATE_TIME_ASC:
		in.Desc = false
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported order %s: only create_time ordering is supported", req.Msg.GetOrder()))
	}
	mods, next, err := h.svc.ListModules(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.ListModulesResponse{
		NextPageToken: next,
		Modules:       modulesToProto(mods),
	}), nil
}

func (h *ModuleHandler) CreateModules(
	ctx context.Context,
	req *connect.Request[modulev1.CreateModulesRequest],
) (*connect.Response[modulev1.CreateModulesResponse], error) {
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
	return connect.NewResponse(&modulev1.CreateModulesResponse{Modules: modulesToProto(mods)}), nil
}

func (h *ModuleHandler) UpdateModules(
	ctx context.Context,
	req *connect.Request[modulev1.UpdateModulesRequest],
) (*connect.Response[modulev1.UpdateModulesResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.UpdateModuleInput, len(values))
	for i, v := range values {
		in := registry.UpdateModuleInput{Module: moduleRefFromProto(v.GetModuleRef())}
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
	return connect.NewResponse(&modulev1.UpdateModulesResponse{Modules: modulesToProto(mods)}), nil
}

func (h *ModuleHandler) DeleteModules(
	ctx context.Context,
	req *connect.Request[modulev1.DeleteModulesRequest],
) (*connect.Response[modulev1.DeleteModulesResponse], error) {
	if err := h.svc.DeleteModules(ctx, moduleRefsFromProto(req.Msg.GetModuleRefs())); err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.DeleteModulesResponse{}), nil
}
