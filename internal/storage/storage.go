package storage

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrNotFound      = errors.New("storage: not found")
	ErrAlreadyExists = errors.New("storage: already exists")
	// ErrDigestMismatch is returned by BlobStore.Put when key != hex(shake256(content)).
	ErrDigestMismatch = errors.New("storage: digest mismatch")
)

// NewID returns a dashless lowercase UUIDv7, the ID format used for every entity.
func NewID() string { return strings.ReplaceAll(uuid.Must(uuid.NewV7()).String(), "-", "") }

// BlobStore is a content-addressed store. key = lowercase hex SHAKE256-512 of content.
type BlobStore interface {
	// Put stores content under key. Idempotent; atomic (temp file + rename).
	// Returns ErrDigestMismatch if key does not match content.
	Put(ctx context.Context, key string, content []byte) error
	// Get returns ErrNotFound if absent.
	Get(ctx context.Context, key string) ([]byte, error)
	Has(ctx context.Context, key string) (bool, error)
	// List returns every blob in the store, in unspecified order. The result
	// may be large; callers that only compare sets should account for that.
	List(ctx context.Context) ([]BlobInfo, error)
	// Delete removes the blob under key. Deleting a missing or invalid key is
	// not an error, matching S3 DeleteObject idempotency.
	Delete(ctx context.Context, key string) error
	// Ping verifies the store is usable (used by /readyz).
	Ping(ctx context.Context) error
}

// BlobInfo describes one stored blob. Key is the lowercase hex digest that
// names the blob; ModTime is the time the object was last written, used by
// garbage collection to protect in-flight uploads.
type BlobInfo struct {
	Key     string
	Size    int64
	ModTime time.Time
}

type OwnerKind int

const (
	OwnerKindUser         OwnerKind = 1
	OwnerKindOrganization OwnerKind = 2
)

type Owner struct {
	ID          string
	Name        string // unique, case-insensitive
	Kind        OwnerKind
	Description string
	CreateTime  time.Time
	UpdateTime  time.Time
}

// User is an Owner with Kind == OwnerKindUser; User.ID == Owner.ID, Username == Owner.Name.
type User struct {
	ID          string
	Username    string
	Admin       bool
	Deactivated bool
	CreateTime  time.Time
	UpdateTime  time.Time
}

// InactiveUser describes a non-admin user whose most recent observed activity
// is older than a cutoff, together with counts of their owned resources.
type InactiveUser struct {
	User
	LastActivity time.Time
	ModuleCount  int
	TokenCount   int
}

const (
	TokenScopeRead  = "read"
	TokenScopeWrite = "write"
)

type Token struct {
	ID           string
	UserID       string
	Hash         []byte // sha256(plaintext token), 32 bytes
	Note         string
	Scope        string // TokenScopeRead or TokenScopeWrite; empty defaults to TokenScopeWrite
	OwnerID      string // optional owner ID restriction; empty = all accessible owners
	CreateTime   time.Time
	ExpireTime   *time.Time // nil = never expires
	LastUsedTime *time.Time
}

// Visibility and ModuleState values equal the buf.registry.module.v1 enum numbers.
type Visibility int

const (
	VisibilityPublic  Visibility = 1
	VisibilityPrivate Visibility = 2
)

type ModuleState int

const (
	ModuleStateActive     ModuleState = 1
	ModuleStateDeprecated ModuleState = 2
)

type Module struct {
	ID               string
	OwnerID          string
	Name             string
	Visibility       Visibility
	State            ModuleState
	Description      string
	URL              string
	DefaultLabelName string // default "main"
	CreateTime       time.Time
	UpdateTime       time.Time
}

// ModuleSearchResult is a module matched by MetadataStore.SearchModules along
// with its owner's name.
type ModuleSearchResult struct {
	Module
	OwnerName string
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// EscapeLike escapes SQL LIKE wildcard characters ('%', '_', and '\') using '\'
// as the escape character, returning a string safe to embed in a parameterized
// LIKE pattern with `ESCAPE '\'`.
func EscapeLike(s string) string {
	return likeEscaper.Replace(s)
}

// FileType values equal buf.registry.module.v1.FileType numbers.
type FileType int

const (
	FileTypeProto   FileType = 1
	FileTypeDoc     FileType = 2
	FileTypeLicense FileType = 3
)

type CommitFile struct {
	Path      string
	Type      FileType
	Digest    []byte // shake256 of content; blob key = hex(Digest)
	SizeBytes int64  // uncompressed byte length of the file content
}

type CommitDep struct {
	CommitID string // the dependency commit
	Direct   bool   // true if imported directly by this commit's files
}

// T023: ExternalCommit is a commit fetched from an upstream BSR registry and
// cached locally. Identified by (Registry, CommitID).
type ExternalCommit struct {
	Registry   string
	CommitID   string
	OwnerID    string
	ModuleID   string
	OwnerName  string
	ModuleName string
	B5Digest   []byte // 64 bytes
	CreateTime time.Time
	FetchedAt  time.Time
}

// T023: ExternalCommitFile is one file belonging to a cached ExternalCommit.
type ExternalCommitFile struct {
	Path   string
	Type   FileType
	Digest []byte // shake256 of content; blob key = hex(Digest)
	Size   int64  // uncompressed byte length of the file content
}

// T023: ExternalDep references a commit on an external registry.
type ExternalDep struct {
	Registry string
	CommitID string
	Direct   bool
}

type Commit struct {
	ID               string
	OwnerID          string
	ModuleID         string
	B5Digest         []byte // 64 bytes
	B4Digest         []byte // 64 bytes
	V1BufYAMLDigest  []byte // blob key bytes of synthesized v1 buf.yaml (always set)
	V1BufLockDigest  []byte // blob key bytes of synthesized v1 buf.lock (nil when no deps)
	CreatedByUserID  string
	SourceControlURL string
	CreateTime       time.Time
	Files            []CommitFile // sorted by Path
	Deps             []CommitDep  // full transitive closure, sorted by CommitID
}

type Label struct {
	ID              string
	OwnerID         string
	ModuleID        string
	Name            string
	CommitID        string
	UpdatedByUserID string
	CreateTime      time.Time
	UpdateTime      time.Time
	ArchiveTime     *time.Time // nil = active
}

type LabelHistoryEntry struct {
	LabelID         string
	CommitID        string
	UpdatedByUserID string
	CreateTime      time.Time
}

// Page is offset pagination. Token is opaque to clients (base64url of the next offset);
// empty NextToken means no more results. Size 0 => 50; max 250.
type Page struct {
	Size  int
	Token string
}

type ListModulesQuery struct {
	OwnerID string // "" = all owners
	Page    Page
	Desc    bool // order by create_time
}

type ListCommitsQuery struct {
	ModuleID string
	Page     Page
	Desc     bool   // order by create_time (default true at API layer)
	IDQuery  string // optional commit-id prefix filter
}

// LabelOrderBy selects the timestamp column used to order ListLabels results.
type LabelOrderBy int

const (
	LabelOrderByCreateTime LabelOrderBy = iota
	LabelOrderByUpdateTime
)

type ListLabelsQuery struct {
	ModuleID        string
	CommitID        string // optional: only labels pointing at this commit
	IncludeArchived bool
	Page            Page
	OrderBy         LabelOrderBy // zero value: LabelOrderByCreateTime
	Desc            bool
}

type MetadataStore interface {
	// Owners / users
	CreateOwner(ctx context.Context, o Owner) error // organizations; users go through CreateUser
	GetOwnerByID(ctx context.Context, id string) (Owner, error)
	GetOwnerByName(ctx context.Context, name string) (Owner, error)
	CreateUser(ctx context.Context, u User) error // inserts owners(kind=user) + users in one tx
	GetUserByID(ctx context.Context, id string) (User, error)
	GetUserByUsername(ctx context.Context, username string) (User, error)
	ListUsers(ctx context.Context) ([]User, error) // ordered deterministically by username
	// ListInactiveUsers returns non-admin users whose most recent activity is
	// strictly before cutoff, ordered by LastActivity then case-insensitive
	// username (ties broken by id). Last activity is the max of create_time,
	// update_time, token create_time/last_used_time, and create_time of commits
	// on the user's modules or authored by the user.
	ListInactiveUsers(ctx context.Context, cutoff time.Time) ([]InactiveUser, error)
	UpdateUser(ctx context.Context, u User) error // Admin, Deactivated, UpdateTime
	// DeleteUser transactionally deletes the user, their owned modules/commits/labels,
	// tokens, web sessions, org memberships, external identities, device authorizations,
	// and owner row. Returns ErrNotFound if missing or not a user; ErrInUse if another
	// owner's commit depends on one of the user's commits.
	DeleteUser(ctx context.Context, userID string) error

	// Tokens
	CreateToken(ctx context.Context, t Token) error
	GetTokenByHash(ctx context.Context, hash []byte) (Token, error)
	TouchToken(ctx context.Context, id string, at time.Time) error // sets last_used_time
	ListTokensForUser(ctx context.Context, userID string) ([]Token, error)
	DeleteToken(ctx context.Context, id string) error

	// Modules
	CreateModule(ctx context.Context, m Module) error
	GetModuleByID(ctx context.Context, id string) (Module, error)
	GetModuleByName(ctx context.Context, ownerID, name string) (Module, error)
	ListModules(ctx context.Context, q ListModulesQuery) (mods []Module, nextToken string, err error)
	// SearchModules returns up to limit modules whose owner name, module name,
	// "owner/module", or description case-insensitively contains query, ordered
	// by lower(owner), lower(module), id. Empty/whitespace queries return nil, nil.
	// Callers must enforce read authorization on returned modules.
	SearchModules(ctx context.Context, query string, limit int) ([]ModuleSearchResult, error)
	UpdateModule(ctx context.Context, m Module) error
	// DeleteModule cascades commits/labels; returns ErrInUse when another module's
	// commit depends on one of its commits.
	DeleteModule(ctx context.Context, id string) error

	// Quotas (T026)
	// CountModulesByOwner returns the number of modules owned by ownerID (0 when none).
	CountModulesByOwner(ctx context.Context, ownerID string) (int, error)
	// SumStoredBytesByOwner returns the sum of size_bytes across distinct file
	// digests referenced by commit_files of commits belonging to modules owned by
	// ownerID. Synthesized v1 buf.yaml/buf.lock blobs are excluded. Returns 0
	// when ownerID owns no modules or has no stored commit files.
	SumStoredBytesByOwner(ctx context.Context, ownerID string) (int64, error)

	// Commits (CreateCommit writes commits + commit_files + commit_deps atomically)
	CreateCommit(ctx context.Context, c Commit) error
	GetCommit(ctx context.Context, id string) (Commit, error) // populates Files and Deps
	GetCommitByDigest(ctx context.Context, moduleID string, b5 []byte) (Commit, error)
	ListCommits(ctx context.Context, q ListCommitsQuery) (commits []Commit, nextToken string, err error) // Files/Deps not populated

	// Labels
	GetLabelByID(ctx context.Context, id string) (Label, error)
	GetLabelByName(ctx context.Context, moduleID, name string) (Label, error)
	ListLabels(ctx context.Context, q ListLabelsQuery) (labels []Label, nextToken string, err error)
	// UpsertLabel creates the label or moves it to commitID, clears archive_time, and appends a
	// label_history row whenever the label is created or its commit changes.
	UpsertLabel(ctx context.Context, moduleID, name, commitID, userID string, at time.Time) (Label, error)
	SetLabelArchived(ctx context.Context, id string, archived bool, at time.Time) (Label, error)
	ListLabelHistory(ctx context.Context, labelID string, page Page, desc bool) (entries []LabelHistoryEntry, nextToken string, err error)

	// Phase 2 (T010): owners
	UpdateOwner(ctx context.Context, o Owner) error // Description, UpdateTime; ErrNotFound
	// DeleteOwner deletes an organization (org_members cascade). ErrNotFound if id is not an
	// organization; ErrInUse if it still owns modules.
	DeleteOwner(ctx context.Context, id string) error
	ListOwners(ctx context.Context, q ListOwnersQuery) (owners []Owner, nextToken string, err error)

	// Phase 2 (T010): organization membership
	// PutOrgMember inserts or updates (Role, UpdateTime; CreateTime kept) a membership.
	// ErrNotFound if OrgID is not an organization or UserID is not a user.
	PutOrgMember(ctx context.Context, m OrgMember) error
	GetOrgMember(ctx context.Context, orgID, userID string) (OrgMember, error)
	ListOrgMembers(ctx context.Context, orgID string) ([]OrgMember, error)          // order: create_time, user_id
	ListUserOrgMemberships(ctx context.Context, userID string) ([]OrgMember, error) // order: create_time, org_id
	DeleteOrgMember(ctx context.Context, orgID, userID string) error                // ErrNotFound

	// Phase 2 (T010, consumed by T013, T043): local credentials.
	// SetUserPasswordHash updates (or clears when hash == "") the user's password hash
	// and revokes all existing web sessions for that user in the same transaction.
	SetUserPasswordHash(ctx context.Context, userID, hash string, at time.Time) error // "" clears; ErrNotFound
	GetUserPasswordHash(ctx context.Context, userID string) (string, error)           // "" if unset; ErrNotFound

	// Phase 2 (T010, consumed by T013): tokens
	GetTokenByID(ctx context.Context, id string) (Token, error)

	// Phase 2 (T010, consumed by T013): OAuth2 device authorizations
	CreateDeviceAuthorization(ctx context.Context, d DeviceAuthorization) error // ErrAlreadyExists on user_code/hash clash
	GetDeviceAuthorizationByDeviceCodeHash(ctx context.Context, hash []byte) (DeviceAuthorization, error)
	GetDeviceAuthorizationByUserCode(ctx context.Context, userCode string) (DeviceAuthorization, error)
	UpdateDeviceAuthorization(ctx context.Context, d DeviceAuthorization) error // Status, UserID, LastPollTime
	DeleteExpiredDeviceAuthorizations(ctx context.Context, before time.Time) (deleted int64, err error)

	// Phase 2 (T030): external OAuth2 identities. A (provider, subject) pair is
	// the stable external account; it maps to exactly one protobay user.
	// CreateExternalIdentity returns ErrAlreadyExists when the pair is taken and
	// ErrNotFound when UserID does not exist.
	CreateExternalIdentity(ctx context.Context, id ExternalIdentity) error
	GetExternalIdentity(ctx context.Context, provider, subject string) (ExternalIdentity, error)
	// GetExternalIdentityByUser returns one identity for the user, ErrNotFound when none.
	GetExternalIdentityByUser(ctx context.Context, userID string) (ExternalIdentity, error)

	// Phase 2 (T021, T023): blob garbage collection
	// ScanBlobReferences calls fn once for every distinct blob digest still
	// referenced by metadata: commit_files.digest, synthesized v1 buf.yaml and
	// buf.lock digests, and cached external_commit_files.digest. It runs outside
	// any write transaction, so it does not block writers; fn must not call back
	// into the store.
	ScanBlobReferences(ctx context.Context, fn func(digest []byte) error) error

	// T023: cached upstream commits and cross-registry dependencies.
	// PutExternalCommit stores an external commit, its files, and its external
	// dependencies atomically. It is idempotent on (Registry, CommitID) conflict.
	PutExternalCommit(ctx context.Context, c ExternalCommit, files []ExternalCommitFile, deps []ExternalDep) error
	// GetExternalCommit returns the cached external commit, its files (sorted by
	// Path), and its external dependencies (sorted by Registry, CommitID), or
	// ErrNotFound if absent.
	GetExternalCommit(ctx context.Context, registry, commitID string) (ExternalCommit, []ExternalCommitFile, []ExternalDep, error)
	// PutCommitExternalDeps records the external dependencies of a local commit
	// atomically. Returns ErrNotFound if commitID or a referenced external commit
	// does not exist.
	PutCommitExternalDeps(ctx context.Context, commitID string, deps []ExternalDep) error
	// ListCommitExternalDeps returns the external dependencies of commitID ordered
	// by (Registry, CommitID).
	ListCommitExternalDeps(ctx context.Context, commitID string) ([]ExternalDep, error)

	// T039: push webhooks.
	CreateWebhook(ctx context.Context, w Webhook) error
	GetWebhook(ctx context.Context, id string) (Webhook, error)
	// ListWebhooks returns webhooks owned by ownerID ordered by created_at, id.
	// When moduleID is non-empty, only webhooks scoped to that module are returned.
	ListWebhooks(ctx context.Context, ownerID, moduleID string) ([]Webhook, error)
	DeleteWebhook(ctx context.Context, id string) error
	// ListMatchingWebhooks returns active webhooks owned by ownerID that apply
	// to moduleID (owner-wide webhooks with empty ModuleID, plus module-scoped
	// webhooks matching moduleID when moduleID is non-empty) and subscribe to
	// event, ordered by created_at, id.
	ListMatchingWebhooks(ctx context.Context, ownerID, moduleID, event string) ([]Webhook, error)

	// T043: server-side Web UI sessions.
	// CreateWebSession inserts a new session row; duplicate ID returns ErrAlreadyExists,
	// unknown UserID returns ErrNotFound.
	CreateWebSession(ctx context.Context, sess WebSession) error
	// GetWebSession returns the session row by ID, or ErrNotFound if absent.
	GetWebSession(ctx context.Context, id string) (WebSession, error)
	// DeleteWebSession removes a single session by ID. Deleting a missing ID is a no-op.
	DeleteWebSession(ctx context.Context, id string) error
	// DeleteUserWebSessions removes every session belonging to userID.
	DeleteUserWebSessions(ctx context.Context, userID string) error
	// DeleteExpiredWebSessions removes sessions whose ExpiresAt is strictly before before.
	DeleteExpiredWebSessions(ctx context.Context, before time.Time) (deleted int64, err error)

	// WithTx runs fn in one write transaction (BEGIN IMMEDIATE). Nested calls reuse the tx.
	WithTx(ctx context.Context, fn func(tx MetadataStore) error) error
	Ping(ctx context.Context) error
	Close() error
}

// ErrInUse: delete blocked by a dependent row (maps to connect.CodeFailedPrecondition).
var ErrInUse = errors.New("storage: in use")

// OrgRole is a user's role in an organization. Values are persisted; do not
// renumber existing constants.
// Privilege order: OrgRoleViewer < OrgRoleMember < OrgRoleOwner.
type OrgRole int

const (
	OrgRoleMember OrgRole = 1 // read private org modules, push/label/create modules in the org
	OrgRoleOwner  OrgRole = 2 // member rights + manage org profile, membership, delete org
	OrgRoleViewer OrgRole = 3 // read private org modules only (no writes or org management)
)

type OrgMember struct {
	OrgID      string // owners.id with Kind == OwnerKindOrganization
	UserID     string
	Role       OrgRole
	CreateTime time.Time
	UpdateTime time.Time
}

type ListOwnersQuery struct {
	Kind      OwnerKind // 0 = all kinds
	NameQuery string    // case-insensitive substring match on name; "" = all
	Page      Page
	Desc      bool // order by create_time
}

type DeviceAuthorizationStatus int

const (
	DeviceAuthorizationPending  DeviceAuthorizationStatus = 1
	DeviceAuthorizationApproved DeviceAuthorizationStatus = 2
	DeviceAuthorizationDenied   DeviceAuthorizationStatus = 3
	DeviceAuthorizationConsumed DeviceAuthorizationStatus = 4 // token issued; terminal
)

// ExternalIdentity links an external OAuth2 provider account to a protobay
// user. Provider is the configured provider id; Subject is the provider's
// stable account identifier (the subject_claim value).
type ExternalIdentity struct {
	Provider   string
	Subject    string
	UserID     string
	CreateTime time.Time
}

// DeviceAuthorization is one RFC 8628 device-flow grant.
type DeviceAuthorization struct {
	ID             string
	DeviceCodeHash []byte // sha256(device_code), 32 bytes; plaintext never stored
	UserCode       string // normalized: 8 chars from "BCDFGHJKLMNPQRSTVWXZ", no dash
	ClientID       string
	ClientName     string
	Status         DeviceAuthorizationStatus
	UserID         string // "" while pending; approving/denying user afterwards
	CreateTime     time.Time
	ExpireTime     time.Time
	LastPollTime   *time.Time
}

// T039: webhook event names.
const (
	WebhookEventCommitPushed = "commit.pushed"
	WebhookEventLabelUpdated = "label.updated"
)

// T039: Webhook is a push webhook subscription owned by a user or organization,
// optionally scoped to a single module.
type Webhook struct {
	ID        string
	OwnerID   string
	ModuleID  string // empty = owner-wide (all modules of OwnerID)
	URL       string
	Secret    string
	Events    string // comma-separated, e.g. "commit.pushed,label.updated"
	Active    bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// WebhookHasEvent reports whether the comma-separated events list contains event.
func WebhookHasEvent(events, event string) bool {
	if event == "" {
		return false
	}
	for _, part := range strings.Split(events, ",") {
		if strings.TrimSpace(part) == event {
			return true
		}
	}
	return false
}

// T043: WebSession is a server-side Web UI browser session persisted in
// web_sessions so sign-out, user deletion, and password changes revoke
// sessions immediately across all replicas.
type WebSession struct {
	ID        string // random 32-byte base64url or hex session ID
	UserID    string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// T043: AdvisoryLocker is an optional interface implemented by MetadataStore
// backends (such as PostgreSQL) that support database-wide non-blocking
// advisory locks for multi-replica coordination (e.g. scheduled blob GC).
// When the lock is acquired, fn runs while the lock is held on a dedicated
// session connection and unlocked before returning. When another replica holds
// the lock, fn is not called and (false, nil) is returned.
type AdvisoryLocker interface {
	WithAdvisoryLock(ctx context.Context, key int64, fn func(context.Context) error) (acquired bool, err error)
}
