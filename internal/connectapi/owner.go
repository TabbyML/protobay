package connectapi

import (
	"context"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
)

// OwnerHandler implements buf.registry.owner.v1.OwnerService.
type OwnerHandler struct {
	ownerv1connect.UnimplementedOwnerServiceHandler

	svc    *registry.Service
	logger *slog.Logger
}

// NewOwnerHandler constructs an OwnerService handler backed by svc.
func NewOwnerHandler(svc *registry.Service, logger *slog.Logger) *OwnerHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &OwnerHandler{svc: svc, logger: logger}
}

func (h *OwnerHandler) GetOwners(
	ctx context.Context,
	req *connect.Request[ownerv1.GetOwnersRequest],
) (*connect.Response[ownerv1.GetOwnersResponse], error) {
	owners, err := h.svc.GetOwners(ctx, ownerRefsFromProto(req.Msg.GetOwnerRefs()))
	if err != nil {
		return nil, toConnectError(ctx, h.logger, err)
	}
	out := make([]*ownerv1.Owner, len(owners))
	for i, o := range owners {
		out[i] = ownerToProto(o)
	}
	return connect.NewResponse(&ownerv1.GetOwnersResponse{Owners: out}), nil
}
