package connectapi

import (
	"context"
	"errors"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/compiler"
	"github.com/icycodes/protobuf-registry/internal/registry"
)

// FileDescriptorSetHandler implements buf.registry.module.v1.FileDescriptorSetService.
type FileDescriptorSetHandler struct {
	modulev1connect.UnimplementedFileDescriptorSetServiceHandler
	reg    *registry.Service
	logger *slog.Logger
}

// NewFileDescriptorSetHandler creates a FileDescriptorSetService handler backed by reg.
func NewFileDescriptorSetHandler(reg *registry.Service, logger *slog.Logger) *FileDescriptorSetHandler {
	return &FileDescriptorSetHandler{reg: reg, logger: logger}
}

func (h *FileDescriptorSetHandler) GetFileDescriptorSet(
	ctx context.Context,
	req *connect.Request[modulev1.GetFileDescriptorSetRequest],
) (*connect.Response[modulev1.GetFileDescriptorSetResponse], error) {
	if len(req.Msg.GetIncludeTypes()) > 0 || len(req.Msg.GetExcludeTypes()) > 0 {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("include_types and exclude_types are not supported"))
	}

	opts := compiler.FDSOptions{
		ExcludeImports:                req.Msg.GetExcludeImports(),
		IncludeSourceCodeInfo:         req.Msg.GetIncludeSourceCodeInfo(),
		IncludeSourceRetentionOptions: req.Msg.GetIncludeSourceRetentionOptions(),
	}
	fds, commit, err := h.reg.GetFileDescriptorSet(ctx, fdsResourceRefFromProto(req.Msg.GetResourceRef()), opts)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1.GetFileDescriptorSetResponse{
		FileDescriptorSet: fds,
		Commit:            commitToProto(commit),
	}), nil
}

func fdsResourceRefFromProto(ref *modulev1.ResourceRef) registry.FDSResourceRef {
	if ref == nil {
		return registry.FDSResourceRef{}
	}
	if ref.HasId() {
		return registry.FDSResourceRef{ID: ref.GetId()}
	}
	name := ref.GetName()
	if name == nil {
		return registry.FDSResourceRef{}
	}
	return registry.FDSResourceRef{
		Owner:     name.GetOwner(),
		Module:    name.GetModule(),
		LabelName: name.GetLabelName(),
		Ref:       name.GetRef(),
	}
}
