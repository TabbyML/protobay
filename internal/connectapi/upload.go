package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/digest"
	"github.com/icycodes/protobuf-registry/internal/registry"
)

// UploadHandler implements buf.registry.module.v1.UploadService.
type UploadHandler struct {
	modulev1connect.UnimplementedUploadServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewUploadHandler constructs a v1 UploadService handler backed by svc.
func NewUploadHandler(svc *registry.Service, logger *slog.Logger) *UploadHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &UploadHandler{svc: svc, logger: logger}
}

func (h *UploadHandler) Upload(
	ctx context.Context,
	req *connect.Request[modulev1.UploadRequest],
) (*connect.Response[modulev1.UploadResponse], error) {
	contents := req.Msg.GetContents()
	in := registry.UploadInput{
		Contents:     make([]registry.UploadContent, len(contents)),
		DepCommitIDs: req.Msg.GetDepCommitIds(),
	}
	for i, c := range contents {
		files := make([]digest.File, len(c.GetFiles()))
		for j, f := range c.GetFiles() {
			files[j] = digest.File{Path: f.GetPath(), Content: f.GetContent()}
		}
		in.Contents[i] = registry.UploadContent{
			Module:           moduleRefFromProto(c.GetModuleRef()),
			Files:            files,
			Labels:           scopedLabelRefsFromProto(c.GetScopedLabelRefs()),
			SourceControlURL: c.GetSourceControlUrl(),
		}
	}
	commits, err := h.svc.Upload(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := make([]*modulev1.Commit, len(commits))
	for i, c := range commits {
		out[i] = commitToProto(c)
	}
	return connect.NewResponse(&modulev1.UploadResponse{Commits: out}), nil
}
