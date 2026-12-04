// Package registry implements the registry domain service: module and owner
// management, uploads (B5/B4 digests, dependency closure, CAS writes), and the
// module/commit resolution helpers shared by the ConnectRPC handlers.
package registry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/audit"
	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/webhooks"
	"github.com/TabbyML/protobay/internal/writethrottle"
)

// WebhookEmitter receives domain events for asynchronous push webhook delivery (T039).
// Implemented by *webhooks.Dispatcher.
type WebhookEmitter interface {
	Emit(ev webhooks.Event) bool
}

// Compiler is implemented by internal/compiler (T007). files = the module's files,
// deps = files of all transitive dep commits. Returns a descriptive error on compile failure.
type Compiler interface {
	Validate(ctx context.Context, files, deps []digest.File) error
}

// ExternalFetcher resolves, B5-verifies, and caches commits from allowed
// upstream BSR-compatible registries (T023). Implemented by *upstream.Fetcher.
type ExternalFetcher interface {
	FetchCommit(ctx context.Context, registry, commitID string) (storage.ExternalCommit, []storage.ExternalCommitFile, []storage.ExternalDep, error)
}

// Quotas configures per-account resource limits for user-owned resources (T026).
// Zero values disable the corresponding limit (unlimited). Organization-owned
// resources are not subject to user quotas.
type Quotas struct {
	MaxModulesPerUser     int
	MaxStoredBytesPerUser int64
}

// Options configures a Service.
type Options struct {
	PublicHost string // e.g. "bsr.example.com" or "localhost:8443"
	// AllowAnonymousRead permits unauthenticated reads of public modules and owners
	// (config auth.allow_anonymous_read).
	AllowAnonymousRead bool
	ValidateOnUpload   bool     // T007 hook
	Compiler           Compiler // nil = no upload validation
	// WriteThrottle enforces a per-user fixed-window write rate limit (T025).
	// Nil disables write throttling.
	WriteThrottle *writethrottle.Throttle
	// Quotas enforces per-user module count and stored bytes limits (T026).
	Quotas Quotas
	// RestrictPublicToAdmins limits creating public modules or changing a
	// module's visibility to public to admin principals (T032).
	RestrictPublicToAdmins bool
	// ExternalFetcher resolves and caches external cross-registry dependencies
	// (T023). Nil disables cross-registry dependency resolution.
	ExternalFetcher ExternalFetcher
	// Webhooks receives commit.pushed and label.updated events asynchronously (T039).
	// Nil disables webhook emission.
	Webhooks WebhookEmitter
	// Logger receives structured audit logs for mutating governance actions.
	// Nil falls back to slog.Default().
	Logger *slog.Logger
}

// Service is the registry domain service.
type Service struct {
	meta  storage.MetadataStore
	blobs storage.BlobStore
	opts  Options
	now   func() time.Time
}

// New constructs a Service over the given stores.
func New(meta storage.MetadataStore, blobs storage.BlobStore, opts Options) *Service {
	return &Service{
		meta:  meta,
		blobs: blobs,
		opts:  opts,
		now:   time.Now,
	}
}

// AllowAnonymousRead reports whether unauthenticated callers may read public
// modules and owners.
func (s *Service) AllowAnonymousRead() bool {
	return s.opts.AllowAnonymousRead
}

func (s *Service) logger() *slog.Logger {
	if s.opts.Logger != nil {
		return s.opts.Logger
	}
	return slog.Default()
}

func auditActor(p auth.Principal) string {
	return audit.Actor(p.Username, p.UserID)
}

func auditErrorOutcome(err error) string {
	if errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrUnauthenticated) {
		return audit.OutcomeDenied
	}
	return audit.OutcomeFailure
}

func ownerNameOrID(ctx context.Context, meta storage.MetadataStore, hint, ownerID string) string {
	if hint != "" {
		return hint
	}
	if o, err := meta.GetOwnerByID(ctx, ownerID); err == nil && o.Name != "" {
		return o.Name
	}
	return ownerID
}

func visibilityName(v storage.Visibility) string {
	switch v {
	case storage.VisibilityPublic:
		return "public"
	case storage.VisibilityPrivate:
		return "private"
	default:
		return fmt.Sprintf("unknown(%d)", v)
	}
}

func orgRoleName(r storage.OrgRole) string {
	switch r {
	case storage.OrgRoleOwner:
		return "owner"
	case storage.OrgRoleMember:
		return "member"
	case storage.OrgRoleViewer:
		return "viewer"
	default:
		return fmt.Sprintf("unknown(%d)", r)
	}
}

func ownerRefTarget(ref OwnerRefInput) string {
	if ref.Name != "" {
		return ref.Name
	}
	return ref.ID
}

// RestrictPublicToAdmins reports whether creating public modules or switching
// a module's visibility to public is restricted to site administrators.
func (s *Service) RestrictPublicToAdmins() bool {
	return s.opts.RestrictPublicToAdmins
}

var (
	ErrInvalidArgument    = errors.New("registry: invalid argument")
	ErrPermissionDenied   = auth.ErrPermissionDenied // same value, defined in internal/auth (T004)
	ErrUnauthenticated    = auth.ErrUnauthenticated
	ErrFailedPrecondition = errors.New("registry: failed precondition")
	ErrRateLimited        = errors.New("registry: write rate limit exceeded")
	ErrQuotaExceeded      = errors.New("registry: quota exceeded")
)

// QuotaExceededError is returned when an operation would exceed a configured
// per-user account quota (T026). It matches errors.Is(err, ErrQuotaExceeded)
// and includes current usage, requested delta, and configured limit.
type QuotaExceededError struct {
	Resource string // "modules" or "stored_bytes"
	Current  int64
	Delta    int64
	Limit    int64
}

func (e *QuotaExceededError) Error() string {
	switch e.Resource {
	case "modules":
		return fmt.Sprintf("module quota exceeded: account owns %d modules, adding %d would exceed limit of %d", e.Current, e.Delta, e.Limit)
	case "stored_bytes":
		if e.Delta == 0 {
			return fmt.Sprintf("storage quota exceeded: account stores %d bytes, exceeding limit of %d bytes", e.Current, e.Limit)
		}
		return fmt.Sprintf("storage quota exceeded: account stores %d bytes, adding %d bytes would exceed limit of %d bytes", e.Current, e.Delta, e.Limit)
	default:
		return fmt.Sprintf("quota exceeded for %s: current %d + %d exceeds limit of %d", e.Resource, e.Current, e.Delta, e.Limit)
	}
}

func (e *QuotaExceededError) Unwrap() error {
	return ErrQuotaExceeded
}

// RateLimitError is returned when an authenticated user exceeds the configured
// per-user write rate limit. It matches errors.Is(err, ErrRateLimited) and
// carries RetryAfter for callers setting HTTP Retry-After headers.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("write rate limit exceeded; retry after %ds", writethrottle.RetryAfterSeconds(e.RetryAfter))
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

// checkWriteRate enforces the optional per-user write rate limit (T025).
// Callers must verify p.Authenticated() first so anonymous requests fail with
// ErrUnauthenticated and never consume quota.
func (s *Service) checkWriteRate(p auth.Principal) error {
	if s.opts.WriteThrottle == nil || p.UserID == "" {
		return nil
	}
	if retryAfter, ok := s.opts.WriteThrottle.Allow(p.UserID); !ok {
		return &RateLimitError{RetryAfter: retryAfter}
	}
	return nil
}

// invalidArgumentf returns an error wrapping ErrInvalidArgument with a client-visible message.
func invalidArgumentf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidArgument, fmt.Sprintf(format, args...))
}

// timestamp returns the current time in UTC truncated to the microsecond
// precision persisted by the metadata store.
func (s *Service) timestamp() time.Time {
	return s.now().UTC().Truncate(time.Microsecond)
}

// ModuleRefInput identifies a module by ID or by owner/module name. Exactly one
// of ID or (Owner, Module) must be set.
type ModuleRefInput struct {
	ID     string
	Owner  string
	Module string
}

// String renders the reference for error messages.
func (r ModuleRefInput) String() string {
	if r.ID != "" {
		return r.ID
	}
	return r.Owner + "/" + r.Module
}

// ResolveModuleRef looks up the module identified by ref. It performs no
// authorization; callers combine it with CheckModuleRead or CheckModuleWrite.
func (s *Service) ResolveModuleRef(ctx context.Context, ref ModuleRefInput) (storage.Module, error) {
	return resolveModuleRef(ctx, s.meta, ref)
}

func resolveModuleRef(ctx context.Context, meta storage.MetadataStore, ref ModuleRefInput) (storage.Module, error) {
	switch {
	case ref.ID != "" && (ref.Owner != "" || ref.Module != ""):
		return storage.Module{}, invalidArgumentf("module ref must set either id or name, not both")
	case ref.ID != "":
		m, err := meta.GetModuleByID(ctx, ref.ID)
		if err != nil {
			return storage.Module{}, fmt.Errorf("module %q: %w", ref.ID, err)
		}
		return m, nil
	case ref.Owner != "" && ref.Module != "":
		owner, err := meta.GetOwnerByName(ctx, ref.Owner)
		if err != nil {
			return storage.Module{}, fmt.Errorf("module %s: owner: %w", ref, err)
		}
		m, err := meta.GetModuleByName(ctx, owner.ID, ref.Module)
		if err != nil {
			return storage.Module{}, fmt.Errorf("module %s: %w", ref, err)
		}
		return m, nil
	default:
		return storage.Module{}, invalidArgumentf("module ref requires an id or an owner and module name")
	}
}

// CheckModuleRead returns nil when the principal in ctx may read m.
func (s *Service) CheckModuleRead(ctx context.Context, m storage.Module) error {
	return s.checkModuleRead(ctx, s.meta, m)
}

// checkModuleRead is CheckModuleRead resolving the org role through meta (which may be a tx).
func (s *Service) checkModuleRead(ctx context.Context, meta storage.MetadataStore, m storage.Module) error {
	p := auth.FromContext(ctx)
	var role storage.OrgRole
	if m.Visibility != storage.VisibilityPublic {
		var err error
		if role, err = orgRoleOf(ctx, meta, p, m.OwnerID); err != nil {
			return err
		}
	}
	return auth.CanReadModule(p, m, role, s.opts.AllowAnonymousRead)
}

// checkModuleReadNotFound enforces read access on m for read-only endpoints.
// Unauthenticated callers when anonymous reads are disabled still receive
// ErrUnauthenticated; all other denials on private modules are masked as
// storage.ErrNotFound so callers cannot probe whether a private module exists.
func (s *Service) checkModuleReadNotFound(ctx context.Context, m storage.Module) error {
	err := s.CheckModuleRead(ctx, m)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrPermissionDenied) {
		if !s.opts.AllowAnonymousRead && !auth.FromContext(ctx).Authenticated() {
			return ErrUnauthenticated
		}
		return storage.ErrNotFound
	}
	return err
}

func moduleRefError(ref ModuleRefInput, err error) error {
	if ref.ID != "" {
		return fmt.Errorf("module %q: %w", ref.ID, err)
	}
	return fmt.Errorf("module %s: %w", ref, err)
}

// CheckModuleWrite returns nil when the principal in ctx may mutate m.
func (s *Service) CheckModuleWrite(ctx context.Context, m storage.Module) error {
	return checkModuleWrite(ctx, s.meta, m)
}

// checkModuleWrite is CheckModuleWrite resolving the org role through meta (which may be a tx).
func checkModuleWrite(ctx context.Context, meta storage.MetadataStore, m storage.Module) error {
	p := auth.FromContext(ctx)
	role, err := orgRoleOf(ctx, meta, p, m.OwnerID)
	if err != nil {
		return err
	}
	return auth.CanWriteModule(p, m, role)
}

// orgRoleOf returns p's role in the organization ownerID, or 0 when p is
// anonymous, ownerID is p itself, or p is not a member.
func orgRoleOf(ctx context.Context, meta storage.MetadataStore, p auth.Principal, ownerID string) (storage.OrgRole, error) {
	if !p.Authenticated() || ownerID == p.UserID {
		return 0, nil
	}
	m, err := meta.GetOrgMember(ctx, ownerID, p.UserID)
	if errors.Is(err, storage.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("lookup org membership: %w", err)
	}
	return m.Role, nil
}

// checkAnonymousRead rejects anonymous callers when anonymous reads are disabled.
func (s *Service) checkAnonymousRead(ctx context.Context) error {
	if !s.opts.AllowAnonymousRead && !auth.FromContext(ctx).Authenticated() {
		return ErrUnauthenticated
	}
	return nil
}

// NormalizeCommitID accepts a dashless (32 hex) or dashed (36 char) UUID commit
// ID in any case and returns the dashless lowercase form.
func NormalizeCommitID(id string) (string, error) {
	normalized := strings.ToLower(id)
	if len(normalized) == 36 {
		if normalized[8] != '-' || normalized[13] != '-' || normalized[18] != '-' || normalized[23] != '-' {
			return "", invalidArgumentf("invalid commit id %q", id)
		}
		normalized = strings.ReplaceAll(normalized, "-", "")
	}
	if len(normalized) != 32 {
		return "", invalidArgumentf("invalid commit id %q", id)
	}
	for i := range len(normalized) {
		c := normalized[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", invalidArgumentf("invalid commit id %q", id)
		}
	}
	return normalized, nil
}
