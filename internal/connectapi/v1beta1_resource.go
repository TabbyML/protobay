package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
)

// V1Beta1ResourceHandler implements buf.registry.module.v1beta1.ResourceService.
type V1Beta1ResourceHandler struct {
	modulev1beta1connect.UnimplementedResourceServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewV1Beta1ResourceHandler constructs a v1beta1 ResourceService handler backed by svc.
func NewV1Beta1ResourceHandler(svc *registry.Service, logger *slog.Logger) *V1Beta1ResourceHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &V1Beta1ResourceHandler{svc: svc, logger: logger}
}

func (h *V1Beta1ResourceHandler) GetResources(
	ctx context.Context,
	req *connect.Request[modulev1beta1.GetResourcesRequest],
) (*connect.Response[modulev1beta1.GetResourcesResponse], error) {
	digestType, err := v1beta1DigestType(req.Msg.GetDigestType())
	if err != nil {
		return nil, err
	}
	resources, err := h.svc.GetResources(ctx, v1beta1ResourceRefsFromProto(req.Msg.GetResourceRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := make([]*modulev1beta1.Resource, len(resources))
	for i, r := range resources {
		switch r.Kind {
		case registry.ResourceKindCommit:
			out[i] = &modulev1beta1.Resource{Value: &modulev1beta1.Resource_Commit{Commit: v1beta1CommitToProto(r.Commit, digestType)}}
		case registry.ResourceKindLabel:
			out[i] = &modulev1beta1.Resource{Value: &modulev1beta1.Resource_Label{Label: v1beta1LabelToProto(r.Label)}}
		default:
			out[i] = &modulev1beta1.Resource{Value: &modulev1beta1.Resource_Module{Module: v1beta1ModuleToProto(r.Module)}}
		}
	}
	return connect.NewResponse(&modulev1beta1.GetResourcesResponse{Resources: out}), nil
}
