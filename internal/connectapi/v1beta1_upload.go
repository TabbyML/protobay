package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/registry"
)

// V1Beta1UploadHandler implements buf.registry.module.v1beta1.UploadService (T023).
type V1Beta1UploadHandler struct {
	modulev1beta1connect.UnimplementedUploadServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewV1Beta1UploadHandler constructs a v1beta1 UploadService handler backed by svc.
func NewV1Beta1UploadHandler(svc *registry.Service, logger *slog.Logger) *V1Beta1UploadHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &V1Beta1UploadHandler{svc: svc, logger: logger}
}

// Upload converts the v1beta1 request (including cross-registry DepRefs) into
// registry.UploadInput and returns the created or reused commits with B5 digests.
func (h *V1Beta1UploadHandler) Upload(
	ctx context.Context,
	req *connect.Request[modulev1beta1.UploadRequest],
) (*connect.Response[modulev1beta1.UploadResponse], error) {
	contents := req.Msg.GetContents()
	depRefs := req.Msg.GetDepRefs()
	in := registry.UploadInput{
		Contents: make([]registry.UploadContent, len(contents)),
		DepRefs:  make([]registry.DepRefInput, len(depRefs)),
	}
	for i, c := range contents {
		files := make([]digest.File, len(c.GetFiles()))
		for j, f := range c.GetFiles() {
			files[j] = digest.File{Path: f.GetPath(), Content: f.GetContent()}
		}
		in.Contents[i] = registry.UploadContent{
			Module:           v1beta1ModuleRefFromProto(c.GetModuleRef()),
			Files:            files,
			Labels:           v1beta1ScopedLabelRefsFromProto(c.GetScopedLabelRefs()),
			SourceControlURL: c.GetSourceControlUrl(),
		}
	}
	for i, d := range depRefs {
		in.DepRefs[i] = registry.DepRefInput{
			CommitID: d.GetCommitId(),
			Registry: d.GetRegistry(),
		}
	}
	commits, err := h.svc.Upload(ctx, in)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&modulev1beta1.UploadResponse{
		Commits: v1beta1CommitsToProto(commits, modulev1beta1.DigestType_DIGEST_TYPE_B5),
	}), nil
}
