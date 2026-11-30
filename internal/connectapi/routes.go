package connectapi

import (
	"log/slog"
	"net/http"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// Mux is the minimal HTTP registration interface satisfied by *server.Server
// and *http.ServeMux.
type Mux interface {
	Handle(pattern string, handler http.Handler)
}

// Dependencies holds the services mounted onto the ConnectRPC router.
// Subsequent tickets append additional fields here as new services land.
type Dependencies struct {
	Meta   storage.MetadataStore
	Logger *slog.Logger
}

// Register mounts all ConnectRPC service handlers on mux using opts.
// Each ticket appends its own service registrations below without reordering
// existing lines.
func Register(mux Mux, deps Dependencies, opts ...connect.HandlerOption) {
	// T004: buf.alpha.registry.v1alpha1.AuthnService
	if deps.Meta != nil {
		mux.Handle(registryv1alpha1connect.NewAuthnServiceHandler(NewAuthnHandler(deps.Meta, deps.Logger), opts...))
	}
}
