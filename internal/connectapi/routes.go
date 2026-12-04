package connectapi

import (
	"log/slog"
	"net/http"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/metrics"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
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
	Metrics  *metrics.Registry
}

// Register mounts all ConnectRPC service handlers on mux using opts.
// Each ticket appends its own service registrations below without reordering
// existing lines.
func Register(mux Mux, deps Dependencies, opts ...connect.HandlerOption) {
	if deps.Metrics != nil {
		// Prepend metrics interceptor as the outermost layer so total RPC
		// duration and auth rejections are recorded alongside handler outcomes.
		opts = append([]connect.HandlerOption{connect.WithInterceptors(deps.Metrics.Interceptor())}, opts...)
	}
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
	// T006: buf.registry.module.v1.{Commit,Label,Graph,Download,Resource}Service and
	// buf.registry.module.v1beta1.{Commit,Label,Graph,Download,Resource,Module}Service
	if deps.Registry != nil {
		mux.Handle(modulev1connect.NewCommitServiceHandler(NewCommitHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1connect.NewLabelServiceHandler(NewLabelHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1connect.NewGraphServiceHandler(NewGraphHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1connect.NewDownloadServiceHandler(NewDownloadHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1connect.NewResourceServiceHandler(NewResourceHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1beta1connect.NewCommitServiceHandler(NewV1Beta1CommitHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1beta1connect.NewLabelServiceHandler(NewV1Beta1LabelHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1beta1connect.NewGraphServiceHandler(NewV1Beta1GraphHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1beta1connect.NewDownloadServiceHandler(NewV1Beta1DownloadHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1beta1connect.NewResourceServiceHandler(NewV1Beta1ResourceHandler(deps.Registry, deps.Logger), opts...))
		mux.Handle(modulev1beta1connect.NewModuleServiceHandler(NewV1Beta1ModuleHandler(deps.Registry, deps.Logger), opts...))
	}
	// T007: buf.registry.module.v1.FileDescriptorSetService
	if deps.Registry != nil {
		mux.Handle(modulev1connect.NewFileDescriptorSetServiceHandler(NewFileDescriptorSetHandler(deps.Registry, deps.Logger), opts...))
	}
	// T008: buf.registry.owner.v1.UserService (GetCurrentUser, used by `buf registry whoami`)
	if deps.Meta != nil {
		mux.Handle(ownerv1connect.NewUserServiceHandler(NewUserHandler(deps.Meta, deps.Logger), opts...))
	}
	// T010: buf.registry.owner.v1.OrganizationService
	if deps.Registry != nil {
		mux.Handle(ownerv1connect.NewOrganizationServiceHandler(NewOrganizationHandler(deps.Registry, deps.Logger), opts...))
	}
	// T023: buf.registry.module.v1beta1.UploadService (cross-registry uploads)
	if deps.Registry != nil {
		mux.Handle(modulev1beta1connect.NewUploadServiceHandler(NewV1Beta1UploadHandler(deps.Registry, deps.Logger), opts...))
	}
}
