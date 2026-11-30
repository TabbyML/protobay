package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
)

// ResourceHandler implements buf.registry.module.v1.ResourceService.
type ResourceHandler struct {
	modulev1connect.UnimplementedResourceServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewResourceHandler constructs a v1 ResourceService handler backed by svc.
func NewResourceHandler(svc *registry.Service, logger *slog.Logger) *ResourceHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &ResourceHandler{svc: svc, logger: logger}
}

func (h *ResourceHandler) GetResources(
	ctx context.Context,
	req *connect.Request[modulev1.GetResourcesRequest],
) (*connect.Response[modulev1.GetResourcesResponse], error) {
	resources, err := h.svc.GetResources(ctx, resourceRefsFromProto(req.Msg.GetResourceRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := make([]*modulev1.Resource, len(resources))
	for i, r := range resources {
		out[i] = resourceToProto(r)
	}
	return connect.NewResponse(&modulev1.GetResourcesResponse{Resources: out}), nil
}

// resourceRefFromProto converts a v1 ResourceRef; an unset ref yields an empty
// input that the registry rejects as InvalidArgument.
func resourceRefFromProto(ref *modulev1.ResourceRef) registry.ResourceRefInput {
	if ref == nil {
		return registry.ResourceRefInput{}
	}
	if ref.HasId() {
		return registry.ResourceRefInput{ID: ref.GetId()}
	}
	name := ref.GetName()
	return registry.ResourceRefInput{
		Owner:     name.GetOwner(),
		Module:    name.GetModule(),
		LabelName: name.GetLabelName(),
		Ref:       name.GetRef(),
	}
}

func resourceRefsFromProto(refs []*modulev1.ResourceRef) []registry.ResourceRefInput {
	out := make([]registry.ResourceRefInput, len(refs))
	for i, ref := range refs {
		out[i] = resourceRefFromProto(ref)
	}
	return out
}

func resourceToProto(r registry.Resource) *modulev1.Resource {
	switch r.Kind {
	case registry.ResourceKindCommit:
		return &modulev1.Resource{Value: &modulev1.Resource_Commit{Commit: commitToProto(r.Commit)}}
	case registry.ResourceKindLabel:
		return &modulev1.Resource{Value: &modulev1.Resource_Label{Label: labelToProto(r.Label)}}
	default:
		return &modulev1.Resource{Value: &modulev1.Resource_Module{Module: moduleToProto(r.Module)}}
	}
}
