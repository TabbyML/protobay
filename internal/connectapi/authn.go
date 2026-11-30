package connectapi

import (
	"context"
	"errors"
	"log/slog"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	registryv1alpha1 "buf.build/gen/go/bufbuild/buf/protocolbuffers/go/buf/alpha/registry/v1alpha1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/storage"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// AuthnHandler implements buf.alpha.registry.v1alpha1.AuthnService.
type AuthnHandler struct {
	registryv1alpha1connect.UnimplementedAuthnServiceHandler

	meta   storage.MetadataStore
	logger *slog.Logger
}

// NewAuthnHandler constructs an AuthnService handler backed by meta.
func NewAuthnHandler(meta storage.MetadataStore, logger *slog.Logger) *AuthnHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuthnHandler{
		meta:   meta,
		logger: logger,
	}
}

// GetCurrentUser returns the currently authenticated user.
func (h *AuthnHandler) GetCurrentUser(
	ctx context.Context,
	_ *connect.Request[registryv1alpha1.GetCurrentUserRequest],
) (*connect.Response[registryv1alpha1.GetCurrentUserResponse], error) {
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

	pbUser := &registryv1alpha1.User{
		Id:                 user.ID,
		Username:           user.Username,
		Deactivated:        user.Deactivated,
		UserType:           registryv1alpha1.UserType_USER_TYPE_PERSONAL,
		VerificationStatus: registryv1alpha1.VerificationStatus_VERIFICATION_STATUS_VERIFIED_PUBLISHER,
	}
	if !user.CreateTime.IsZero() {
		pbUser.CreateTime = timestamppb.New(user.CreateTime.UTC())
	}
	if !user.UpdateTime.IsZero() {
		pbUser.UpdateTime = timestamppb.New(user.UpdateTime.UTC())
	}

	return connect.NewResponse(&registryv1alpha1.GetCurrentUserResponse{
		User: pbUser,
	}), nil
}

// GetCurrentUserSubject returns the subject (user ID) of the currently
// authenticated user.
func (h *AuthnHandler) GetCurrentUserSubject(
	ctx context.Context,
	_ *connect.Request[registryv1alpha1.GetCurrentUserSubjectRequest],
) (*connect.Response[registryv1alpha1.GetCurrentUserSubjectResponse], error) {
	p := auth.FromContext(ctx)
	if !p.Authenticated() {
		return nil, toConnectError(ctx, h.logger, auth.ErrUnauthenticated)
	}
	return connect.NewResponse(&registryv1alpha1.GetCurrentUserSubjectResponse{
		Subject: p.UserID,
	}), nil
}
