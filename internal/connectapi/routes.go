package connectapi

import (
	"log/slog"
	"net/http"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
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
	Meta     storage.MetadataStore
	Registry *registry.Service
	Logger   *slog.Logger
}

// Register mounts all ConnectRPC service handlers on mux using opts.
// Each ticket appends its own service registrations below without reordering
// existing lines.
func Register(mux Mux, deps Dependencies, opts ...connect.HandlerOption) {
	// T004: buf.alpha.registry.v1alpha1.AuthnService
	if deps.Meta != nil {
		mux.Handle(registryv1alpha1connect.NewAuthnServiceHandler(NewAuthnHandler(deps.Meta, deps.Logger), opts...))
	}
	// T005: buf.registry.owner.v1.OwnerService, buf.registry.module.v1.{Upload,Module}Service
	if deps.Registry != nil {
		mux.Handle(ownerv1connect.NewOwnerServiceHandler(NewOwnerHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1connect.NewUploadServiceHandler(NewUploadHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1connect.NewModuleServiceHandler(NewModuleHandler(deps.Registry, deps.Logger), opts...))
	}
	// T007: buf.registry.module.v1.FileDescriptorSetService
	if deps.Registry != nil {
		mux.Handle(modulev1connect.NewFileDescriptorSetServiceHandler(NewFileDescriptorSetHandler(deps.Registry, deps.Logger), opts...))
	}
}
