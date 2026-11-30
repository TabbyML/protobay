package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/digest"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// DownloadHandler implements buf.registry.module.v1.DownloadService.
type DownloadHandler struct {
	modulev1connect.UnimplementedDownloadServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewDownloadHandler constructs a v1 DownloadService handler backed by svc.
func NewDownloadHandler(svc *registry.Service, logger *slog.Logger) *DownloadHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &DownloadHandler{svc: svc, logger: logger}
}

func (h *DownloadHandler) Download(
	ctx context.Context,
	req *connect.Request[modulev1.DownloadRequest],
) (*connect.Response[modulev1.DownloadResponse], error) {
	values := req.Msg.GetValues()
	inputs := make([]registry.DownloadInput, len(values))
	for i, v := range values {
		fileTypes := make([]storage.FileType, len(v.GetFileTypes()))
		for j, ft := range v.GetFileTypes() {
			fileTypes[j] = storage.FileType(ft)
		}
		inputs[i] = registry.DownloadInput{
			Resource:           resourceRefFromProto(v.GetResourceRef()),
			FileTypes:          fileTypes,
			Paths:              v.GetPaths(),
			PathsAllowNotExist: v.GetPathsAllowNotExist(),
		}
	}
	contents, err := h.svc.Download(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := make([]*modulev1.DownloadResponse_Content, len(contents))
	for i, c := range contents {
		out[i] = &modulev1.DownloadResponse_Content{
			Commit: commitToProto(c.Commit),
			Files:  filesToProto(c.Files),
		}
	}
	return connect.NewResponse(&modulev1.DownloadResponse{Contents: out}), nil
}

func filesToProto(files []digest.File) []*modulev1.File {
	out := make([]*modulev1.File, len(files))
	for i, f := range files {
		out[i] = &modulev1.File{Path: f.Path, Content: f.Content}
	}
	return out
}
