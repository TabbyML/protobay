package connectapi

import (
	"context"
	"errors"
	"log/slog"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// UserHandler implements buf.registry.owner.v1.UserService. Only
// GetCurrentUser is served; `buf registry whoami` calls it.
type UserHandler struct {
	ownerv1connect.UnimplementedUserServiceHandler

	meta   storage.MetadataStore
	logger *slog.Logger
}

// NewUserHandler constructs a UserService handler backed by meta.
func NewUserHandler(meta storage.MetadataStore, logger *slog.Logger) *UserHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &UserHandler{meta: meta, logger: logger}
}

// GetCurrentUser returns the authenticated user; anonymous callers get
// Unauthenticated.
func (h *UserHandler) GetCurrentUser(
	ctx context.Context,
	_ *connect.Request[ownerv1.GetCurrentUserRequest],
) (*connect.Response[ownerv1.GetCurrentUserResponse], error) {
	p := auth.FromContext(ctx)
	if !p.Authenticated() {
		return nil, toConnectError(ctx, h.logger, auth.ErrUnauthenticated)
	}
	user, err := h.meta.GetUserByID(ctx, p.UserID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, toConnectError(ctx, h.logger, auth.ErrUnauthenticated)
		}
		return nil, toConnectError(ctx, h.logger, err)
	}
	return connect.NewResponse(&ownerv1.GetCurrentUserResponse{User: userToProto(user)}), nil
}

// userToProto renders a storage user as an owner.v1 User.
func userToProto(u storage.User) *ownerv1.User {
	state := ownerv1.UserState_USER_STATE_ACTIVE
	if u.Deactivated {
		state = ownerv1.UserState_USER_STATE_INACTIVE
	}
	role := ownerv1.UserInstanceRole_USER_INSTANCE_ROLE_MEMBER
	if u.Admin {
		role = ownerv1.UserInstanceRole_USER_INSTANCE_ROLE_ADMIN
	}
	return &ownerv1.User{
		Id:                 u.ID,
		CreateTime:         timeToProto(u.CreateTime),
		UpdateTime:         timeToProto(u.UpdateTime),
		Name:               u.Username,
		Type:               ownerv1.UserType_USER_TYPE_STANDARD,
		State:              state,
		VerificationStatus: ownerv1.UserVerificationStatus_USER_VERIFICATION_STATUS_UNVERIFIED,
		UserInstanceRole:   role,
	}
}
