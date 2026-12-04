// Package connectapi implements the ConnectRPC service handlers and error
// translation for the protobuf registry.
package connectapi

import (
	"context"
	"errors"
	"log/slog"
	"strconv"

	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/upstream"
	"github.com/icycodes/protobay/internal/writethrottle"
)

// toConnectError maps domain and storage sentinel errors to Connect error codes
// per architecture spec §3.3. Unknown errors are logged and masked behind a
// generic CodeInternal error so internal causes are never leaked to clients.
func toConnectError(ctx context.Context, logger *slog.Logger, err error) error {
	if err == nil {
		return nil
	}
	var connectErr *connect.Error
	if errors.As(err, &connectErr) {
		return connectErr
	}
	var rateErr *registry.RateLimitError
	if errors.As(err, &rateErr) {
		ce := connect.NewError(connect.CodeResourceExhausted, rateErr)
		ce.Meta().Set("Retry-After", strconv.Itoa(writethrottle.RetryAfterSeconds(rateErr.RetryAfter)))
		return ce
	}
	var quotaErr *registry.QuotaExceededError
	if errors.As(err, &quotaErr) {
		return connect.NewError(connect.CodeResourceExhausted, quotaErr)
	}

	switch {
	case errors.Is(err, registry.ErrRateLimited):
		ce := connect.NewError(connect.CodeResourceExhausted, err)
		ce.Meta().Set("Retry-After", "1")
		return ce
	case errors.Is(err, registry.ErrQuotaExceeded):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, storage.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, storage.ErrAlreadyExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, storage.ErrInUse), errors.Is(err, registry.ErrFailedPrecondition),
		errors.Is(err, upstream.ErrUpstreamsDisabled),
		errors.Is(err, upstream.ErrOfflineCacheMiss),
		errors.Is(err, upstream.ErrDigestMismatch):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, upstream.ErrSSRFBlocked):
		return connect.NewError(connect.CodeFailedPrecondition, upstream.ErrSSRFBlocked)
	case errors.Is(err, upstream.ErrRegistryNotAllowed):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, upstream.ErrMaxCommitBytes):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, registry.ErrInvalidArgument),
		errors.Is(err, upstream.ErrMaxDepDepth),
		errors.Is(err, upstream.ErrDepCycle),
		errors.Is(err, upstream.ErrInvalidCommit):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, auth.ErrPermissionDenied):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, auth.ErrUnauthenticated):
		return connect.NewError(connect.CodeUnauthenticated, err)
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, err)
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, err)
	default:
		if logger == nil {
			logger = slog.Default()
		}
		logger.ErrorContext(ctx, "internal connectapi error", "error", err)
		return connect.NewError(connect.CodeInternal, errors.New("internal error"))
	}
}
