package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// V1Beta1DownloadHandler implements buf.registry.module.v1beta1.DownloadService.
type V1Beta1DownloadHandler struct {
	modulev1beta1connect.UnimplementedDownloadServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewV1Beta1DownloadHandler constructs a v1beta1 DownloadService handler backed by svc.
func NewV1Beta1DownloadHandler(svc *registry.Service, logger *slog.Logger) *V1Beta1DownloadHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &V1Beta1DownloadHandler{svc: svc, logger: logger}
}

// Download returns the filtered module files plus the synthesized v1 buf.yaml
// and (when the commit has deps) buf.lock (§4.4).
func (h *V1Beta1DownloadHandler) Download(
	ctx context.Context,
	req *connect.Request[modulev1beta1.DownloadRequest],
) (*connect.Response[modulev1beta1.DownloadResponse], error) {
	digestType, err := v1beta1DigestType(req.Msg.GetDigestType())
	if err != nil {
		return nil, err
	}
	values := req.Msg.GetValues()
	inputs := make([]registry.DownloadInput, len(values))
	for i, v := range values {
		fileTypes := make([]storage.FileType, len(v.GetFileTypes()))
		for j, ft := range v.GetFileTypes() {
			fileTypes[j] = storage.FileType(ft)
		}
		inputs[i] = registry.DownloadInput{
			Resource:           v1beta1ResourceRefFromProto(v.GetResourceRef()),
			FileTypes:          fileTypes,
			Paths:              v.GetPaths(),
			PathsAllowNotExist: v.GetPathsAllowNotExist(),
		}
	}
	contents, err := h.svc.Download(ctx, inputs)
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := make([]*modulev1beta1.DownloadResponse_Content, len(contents))
	for i, c := range contents {
		content := &modulev1beta1.DownloadResponse_Content{
			Commit:        v1beta1CommitToProto(c.Commit, digestType),
			Files:         v1beta1FilesToProto(c.Files),
			V1BufYamlFile: &modulev1beta1.File{Path: "buf.yaml", Content: c.V1BufYAML},
		}
		if c.V1BufLock != nil {
			content.V1BufLockFile = &modulev1beta1.File{Path: "buf.lock", Content: c.V1BufLock}
		}
		out[i] = content
	}
	return connect.NewResponse(&modulev1beta1.DownloadResponse{Contents: out}), nil
}
