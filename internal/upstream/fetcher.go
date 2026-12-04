package upstream

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/storage"
)

const (
	defaultFetchTimeout   = 30 * time.Second
	defaultMaxCommitBytes = 32 << 20 // 32 MiB
	defaultMaxDepDepth    = 16
)

type registryClients struct {
	httpClient *http.Client
	commits    modulev1connect.CommitServiceClient
	graphs     modulev1connect.GraphServiceClient
	downloads  modulev1connect.DownloadServiceClient
	owners     ownerv1connect.OwnerServiceClient
	modules    modulev1connect.ModuleServiceClient
}

// Fetcher resolves, downloads, B5-verifies, and caches commits from allowed
// upstream BSR-compatible registries.
type Fetcher struct {
	cfg            config.UpstreamsConfig
	meta           storage.MetadataStore
	blobs          storage.BlobStore
	logger         *slog.Logger
	fetchTimeout   time.Duration
	maxCommitBytes int64
	maxDepDepth    int

	registries map[string]config.UpstreamRegistry
	clientsMu  sync.RWMutex
	clients    map[string]*registryClients
	sf         singleflightGroup
	now        func() time.Time
}

// New constructs a Fetcher backed by meta and blobs. If logger is nil,
// slog.Default() is used.
func New(cfg config.UpstreamsConfig, meta storage.MetadataStore, blobs storage.BlobStore, logger *slog.Logger) *Fetcher {
	if logger == nil {
		logger = slog.Default()
	}
	fetchTimeout := time.Duration(cfg.FetchTimeout)
	if fetchTimeout <= 0 {
		fetchTimeout = defaultFetchTimeout
	}
	maxCommitBytes := cfg.MaxCommitBytes
	if maxCommitBytes <= 0 {
		maxCommitBytes = defaultMaxCommitBytes
	}
	maxDepDepth := cfg.MaxDepDepth
	if maxDepDepth <= 0 {
		maxDepDepth = defaultMaxDepDepth
	}

	regs := make(map[string]config.UpstreamRegistry, len(cfg.Registries))
	for _, r := range cfg.Registries {
		host := normalizeHost(r.Host)
		if host == "" {
			continue
		}
		r.Host = host
		r.Scheme = strings.ToLower(strings.TrimSpace(r.Scheme))
		if r.Scheme == "" {
			r.Scheme = "https"
		}
		regs[host] = r
	}

	return &Fetcher{
		cfg:            cfg,
		meta:           meta,
		blobs:          blobs,
		logger:         logger,
		fetchTimeout:   fetchTimeout,
		maxCommitBytes: maxCommitBytes,
		maxDepDepth:    maxDepDepth,
		registries:     regs,
		clients:        make(map[string]*registryClients),
		now:            time.Now,
	}
}

// ResolveRegistry performs a case-insensitive lookup of host in the configured
// upstream allowlist. Returns false if upstreams are disabled or host is not
// allowlisted.
func (f *Fetcher) ResolveRegistry(host string) (config.UpstreamRegistry, bool) {
	if !f.cfg.Enabled {
		return config.UpstreamRegistry{}, false
	}
	r, ok := f.registries[normalizeHost(host)]
	return r, ok
}

// FetchCommit returns the external commit, its files, and its transitive
// external dependencies. Cached commits are returned immediately without
// network calls; cache misses are fetched from the upstream registry,
// recursively resolved, verified against their B5 digest, and persisted.
func (f *Fetcher) FetchCommit(
	ctx context.Context,
	registry, commitID string,
) (storage.ExternalCommit, []storage.ExternalCommitFile, []storage.ExternalDep, error) {
	res, err := f.fetchCommit(ctx, commitKey{}, registry, commitID, 0, nil)
	if err != nil {
		return storage.ExternalCommit{}, nil, nil, err
	}
	return res.commit, res.files, res.deps, nil
}

func (f *Fetcher) fetchCommit(
	ctx context.Context,
	caller commitKey,
	rawRegistry, rawCommitID string,
	depth int,
	ancestors map[commitKey]struct{},
) (fetchResult, error) {
	registry := normalizeHost(rawRegistry)
	commitID := strings.ToLower(strings.TrimSpace(rawCommitID))
	if registry == "" || commitID == "" {
		return fetchResult{}, fmt.Errorf("%w: registry and commit_id are required", ErrInvalidCommit)
	}
	if !f.cfg.Enabled {
		return fetchResult{}, ErrUpstreamsDisabled
	}
	regCfg, ok := f.ResolveRegistry(registry)
	if !ok {
		return fetchResult{}, fmt.Errorf("%w: %q", ErrRegistryNotAllowed, registry)
	}

	key := commitKey{registry: registry, commitID: commitID}
	if _, seen := ancestors[key]; seen {
		return fetchResult{}, fmt.Errorf("%w: %s", ErrDepCycle, key)
	}
	if depth > f.maxDepDepth {
		return fetchResult{}, fmt.Errorf("%w: depth %d exceeds limit %d at %s", ErrMaxDepDepth, depth, f.maxDepDepth, key)
	}

	// Fast path: cache hit works 100% offline.
	if c, files, deps, err := f.meta.GetExternalCommit(ctx, registry, commitID); err == nil {
		return fetchResult{commit: c, files: files, deps: deps}, nil
	} else if !errors.Is(err, storage.ErrNotFound) {
		return fetchResult{}, fmt.Errorf("upstream: cache lookup %s: %w", key, err)
	}

	if f.cfg.Offline {
		return fetchResult{}, fmt.Errorf("%w: %s", ErrOfflineCacheMiss, key)
	}

	return f.sf.do(ctx, caller, key, f.fetchTimeout, func(flightCtx context.Context) (fetchResult, error) {
		if c, files, deps, err := f.meta.GetExternalCommit(flightCtx, registry, commitID); err == nil {
			return fetchResult{commit: c, files: files, deps: deps}, nil
		} else if !errors.Is(err, storage.ErrNotFound) {
			return fetchResult{}, fmt.Errorf("upstream: cache lookup %s: %w", key, err)
		}
		return f.fetchAndVerify(flightCtx, regCfg, key, depth, ancestors)
	})
}

func (f *Fetcher) fetchAndVerify(
	ctx context.Context,
	regCfg config.UpstreamRegistry,
	key commitKey,
	depth int,
	ancestors map[commitKey]struct{},
) (fetchResult, error) {
	clients := f.clientsFor(regCfg)

	// 1. Fetch commit metadata (expected B5 digest, create_time, owner/module IDs).
	commitsResp, err := clients.commits.GetCommits(ctx, connect.NewRequest(&modulev1.GetCommitsRequest{
		ResourceRefs: []*modulev1.ResourceRef{
			{Value: &modulev1.ResourceRef_Id{Id: key.commitID}},
		},
	}))
	if err != nil {
		return fetchResult{}, fmt.Errorf("upstream: get commit %s: %w", key, err)
	}
	if len(commitsResp.Msg.GetCommits()) != 1 || commitsResp.Msg.GetCommits()[0] == nil {
		return fetchResult{}, fmt.Errorf("%w: expected 1 commit for %s, got %d", ErrInvalidCommit, key, len(commitsResp.Msg.GetCommits()))
	}
	protoCommit := commitsResp.Msg.GetCommits()[0]
	if id := strings.ToLower(strings.TrimSpace(protoCommit.GetId())); id != "" && id != key.commitID {
		return fetchResult{}, fmt.Errorf("%w: commit id mismatch for %s: got %q", ErrInvalidCommit, key, protoCommit.GetId())
	}
	protoDigest := protoCommit.GetDigest()
	if protoDigest == nil || protoDigest.GetType() != modulev1.DigestType_DIGEST_TYPE_B5 || len(protoDigest.GetValue()) != digest.Size {
		return fetchResult{}, fmt.Errorf("%w: commit %s missing valid B5 digest", ErrInvalidCommit, key)
	}
	expectedB5 := bytes.Clone(protoDigest.GetValue())

	// 2. Best-effort owner_name / module_name resolution (non-fatal if upstream denies or omits).
	ownerName, moduleName := f.resolveNamesBestEffort(ctx, clients, key, protoCommit.GetOwnerId(), protoCommit.GetModuleId())

	// 3. Fetch dependency graph to discover direct dependencies (same-upstream and cross-upstream).
	graphResp, err := clients.graphs.GetGraph(ctx, connect.NewRequest(&modulev1.GetGraphRequest{
		ResourceRefs: []*modulev1.ResourceRef{
			{Value: &modulev1.ResourceRef_Id{Id: key.commitID}},
		},
	}))
	if err != nil {
		return fetchResult{}, fmt.Errorf("upstream: get graph %s: %w", key, err)
	}
	directDeps := extractDirectDeps(key.registry, key.commitID, graphResp.Msg.GetGraph())

	// 4. Recursively fetch and verify dependencies, assembling the full transitive closure.
	nextAncestors := make(map[commitKey]struct{}, len(ancestors)+1)
	for k := range ancestors {
		nextAncestors[k] = struct{}{}
	}
	nextAncestors[key] = struct{}{}

	type depInfo struct {
		b5     []byte
		direct bool
	}
	closure := make(map[commitKey]depInfo)

	for _, depKey := range directDeps {
		depRes, err := f.fetchCommit(ctx, key, depKey.registry, depKey.commitID, depth+1, nextAncestors)
		if err != nil {
			return fetchResult{}, err
		}
		closure[depKey] = depInfo{b5: depRes.commit.B5Digest, direct: true}

		for _, trans := range depRes.deps {
			tk := commitKey{
				registry: normalizeHost(trans.Registry),
				commitID: strings.ToLower(strings.TrimSpace(trans.CommitID)),
			}
			if _, inAnc := nextAncestors[tk]; inAnc {
				return fetchResult{}, fmt.Errorf("%w: %s", ErrDepCycle, tk)
			}
			if _, ok := closure[tk]; ok {
				continue
			}
			tc, _, _, err := f.meta.GetExternalCommit(ctx, tk.registry, tk.commitID)
			if errors.Is(err, storage.ErrNotFound) {
				tRes, fetchErr := f.fetchCommit(ctx, key, tk.registry, tk.commitID, depth+1, nextAncestors)
				if fetchErr != nil {
					return fetchResult{}, fetchErr
				}
				tc = tRes.commit
			} else if err != nil {
				return fetchResult{}, fmt.Errorf("upstream: lookup transitive dep %s of %s: %w", tk, key, err)
			}
			closure[tk] = depInfo{b5: tc.B5Digest, direct: false}
		}
	}

	// 5. Download commit files, enforcing max_commit_bytes.
	dlResp, err := clients.downloads.Download(ctx, connect.NewRequest(&modulev1.DownloadRequest{
		Values: []*modulev1.DownloadRequest_Value{
			{
				ResourceRef: &modulev1.ResourceRef{
					Value: &modulev1.ResourceRef_Id{Id: key.commitID},
				},
			},
		},
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeResourceExhausted && strings.Contains(err.Error(), "read max bytes") {
			return fetchResult{}, fmt.Errorf("%w: %s: %v", ErrMaxCommitBytes, key, err)
		}
		return fetchResult{}, fmt.Errorf("upstream: download %s: %w", key, err)
	}
	if len(dlResp.Msg.GetContents()) != 1 || dlResp.Msg.GetContents()[0] == nil {
		return fetchResult{}, fmt.Errorf("%w: expected 1 content for %s, got %d", ErrInvalidCommit, key, len(dlResp.Msg.GetContents()))
	}
	content := dlResp.Msg.GetContents()[0]
	if c := content.GetCommit(); c != nil {
		if id := strings.ToLower(strings.TrimSpace(c.GetId())); id != "" && id != key.commitID {
			return fetchResult{}, fmt.Errorf("%w: download commit id mismatch for %s: got %q", ErrInvalidCommit, key, c.GetId())
		}
	}

	rawFiles := content.GetFiles()
	var totalBytes int64
	digestFiles := make([]digest.File, 0, len(rawFiles))
	for _, rf := range rawFiles {
		p := rf.GetPath()
		data := rf.GetContent()
		n := int64(len(data))
		if n > f.maxCommitBytes || totalBytes > f.maxCommitBytes-n {
			return fetchResult{}, fmt.Errorf("%w: commit %s exceeds limit of %d bytes", ErrMaxCommitBytes, key, f.maxCommitBytes)
		}
		totalBytes += n
		if _, ok := digest.FileTypeForPath(p); !ok {
			return fetchResult{}, fmt.Errorf("%w: commit %s contains invalid or unsupported file path %q", ErrInvalidCommit, key, p)
		}
		digestFiles = append(digestFiles, digest.File{Path: p, Content: data})
	}
	slices.SortFunc(digestFiles, func(a, b digest.File) int {
		return cmp.Compare(a.Path, b.Path)
	})
	for i := 1; i < len(digestFiles); i++ {
		if digestFiles[i].Path == digestFiles[i-1].Path {
			return fetchResult{}, fmt.Errorf("%w: commit %s contains duplicate file path %q", ErrInvalidCommit, key, digestFiles[i].Path)
		}
	}

	// 6. Recompute B5 digest locally over files + transitive dep B5 digests and verify.
	depKeys := make([]commitKey, 0, len(closure))
	for k := range closure {
		depKeys = append(depKeys, k)
	}
	slices.SortFunc(depKeys, compareCommitKey)

	depB5 := make([][]byte, 0, len(depKeys))
	var extDeps []storage.ExternalDep
	if len(depKeys) > 0 {
		extDeps = make([]storage.ExternalDep, 0, len(depKeys))
		for _, dk := range depKeys {
			info := closure[dk]
			depB5 = append(depB5, info.b5)
			extDeps = append(extDeps, storage.ExternalDep{
				Registry: dk.registry,
				CommitID: dk.commitID,
				Direct:   info.direct,
			})
		}
	}

	actualB5, err := digest.B5(digestFiles, depB5)
	if err != nil {
		return fetchResult{}, fmt.Errorf("upstream: compute b5 for %s: %w", key, err)
	}
	if !bytes.Equal(actualB5, expectedB5) {
		return fetchResult{}, fmt.Errorf("%w: commit %s: got %s, want %s",
			ErrDigestMismatch, key, digest.String(digest.TypeB5, actualB5), digest.String(digest.TypeB5, expectedB5))
	}

	// 7. Store file blobs in BlobStore and persist metadata atomically.
	var extFiles []storage.ExternalCommitFile
	if len(digestFiles) > 0 {
		extFiles = make([]storage.ExternalCommitFile, len(digestFiles))
		for i, df := range digestFiles {
			ft, _ := digest.FileTypeForPath(df.Path)
			fileDigest := digest.Shake256(df.Content)
			blobKey := hex.EncodeToString(fileDigest)
			if err := f.blobs.Put(ctx, blobKey, df.Content); err != nil {
				return fetchResult{}, fmt.Errorf("upstream: store blob %s for %s: %w", blobKey, key, err)
			}
			extFiles[i] = storage.ExternalCommitFile{
				Path:   df.Path,
				Type:   storage.FileType(ft),
				Digest: fileDigest,
				Size:   int64(len(df.Content)),
			}
		}
	}

	fetchedAt := f.now().UTC().Truncate(time.Microsecond)
	createTime := fetchedAt
	if ts := protoCommit.GetCreateTime(); ts != nil && ts.IsValid() {
		createTime = ts.AsTime().UTC().Truncate(time.Microsecond)
	}
	extCommit := storage.ExternalCommit{
		Registry:   key.registry,
		CommitID:   key.commitID,
		OwnerID:    protoCommit.GetOwnerId(),
		ModuleID:   protoCommit.GetModuleId(),
		OwnerName:  ownerName,
		ModuleName: moduleName,
		B5Digest:   expectedB5,
		CreateTime: createTime,
		FetchedAt:  fetchedAt,
	}
	if err := f.meta.PutExternalCommit(ctx, extCommit, extFiles, extDeps); err != nil {
		return fetchResult{}, fmt.Errorf("upstream: persist %s: %w", key, err)
	}
	return fetchResult{commit: extCommit, files: extFiles, deps: extDeps}, nil
}

func (f *Fetcher) resolveNamesBestEffort(
	ctx context.Context,
	clients *registryClients,
	key commitKey,
	ownerID, moduleID string,
) (ownerName, moduleName string) {
	if ownerID != "" {
		resp, err := clients.owners.GetOwners(ctx, connect.NewRequest(&ownerv1.GetOwnersRequest{
			OwnerRefs: []*ownerv1.OwnerRef{
				{Value: &ownerv1.OwnerRef_Id{Id: ownerID}},
			},
		}))
		if err != nil {
			f.logger.DebugContext(ctx, "upstream: best-effort GetOwners failed", "commit", key.String(), "owner_id", ownerID, "error", err)
		} else if len(resp.Msg.GetOwners()) > 0 {
			o := resp.Msg.GetOwners()[0]
			if u := o.GetUser(); u != nil {
				ownerName = u.GetName()
			} else if org := o.GetOrganization(); org != nil {
				ownerName = org.GetName()
			}
		}
	}
	if moduleID != "" {
		resp, err := clients.modules.GetModules(ctx, connect.NewRequest(&modulev1.GetModulesRequest{
			ModuleRefs: []*modulev1.ModuleRef{
				{Value: &modulev1.ModuleRef_Id{Id: moduleID}},
			},
		}))
		if err != nil {
			f.logger.DebugContext(ctx, "upstream: best-effort GetModules failed", "commit", key.String(), "module_id", moduleID, "error", err)
		} else if len(resp.Msg.GetModules()) > 0 {
			moduleName = resp.Msg.GetModules()[0].GetName()
		}
	}
	return ownerName, moduleName
}

func (f *Fetcher) clientsFor(reg config.UpstreamRegistry) *registryClients {
	f.clientsMu.RLock()
	c, ok := f.clients[reg.Host]
	f.clientsMu.RUnlock()
	if ok {
		return c
	}

	f.clientsMu.Lock()
	defer f.clientsMu.Unlock()
	if c, ok := f.clients[reg.Host]; ok {
		return c
	}

	httpClient := newHTTPClient(reg, f.cfg.AllowPrivateIPs, f.fetchTimeout)
	scheme := reg.Scheme
	if scheme == "" {
		scheme = "https"
	}
	baseURL := scheme + "://" + reg.Host

	opts := []connect.ClientOption{
		connect.WithInterceptors(authInterceptor(reg)),
	}
	downloadOpts := append(slices.Clone(opts), connect.WithReadMaxBytes(wireMaxBytes(f.maxCommitBytes)))

	c = &registryClients{
		httpClient: httpClient,
		commits:    modulev1connect.NewCommitServiceClient(httpClient, baseURL, opts...),
		graphs:     modulev1connect.NewGraphServiceClient(httpClient, baseURL, opts...),
		downloads:  modulev1connect.NewDownloadServiceClient(httpClient, baseURL, downloadOpts...),
		owners:     ownerv1connect.NewOwnerServiceClient(httpClient, baseURL, opts...),
		modules:    modulev1connect.NewModuleServiceClient(httpClient, baseURL, opts...),
	}
	f.clients[reg.Host] = c
	return c
}

// extractDirectDeps returns the deduplicated, deterministically sorted direct
// dependencies of commitID from an upstream GetGraph response. Commits listed
// in Graph.RegistryCommitIds resolve to their indicated registry; all other
// commits belong to defaultRegistry.
func extractDirectDeps(defaultRegistry, commitID string, g *modulev1.Graph) []commitKey {
	if g == nil {
		return nil
	}
	regByCommit := make(map[string]string, len(g.GetRegistryCommitIds()))
	for _, rc := range g.GetRegistryCommitIds() {
		id := strings.ToLower(strings.TrimSpace(rc.GetCommitId()))
		reg := normalizeHost(rc.GetRegistry())
		if id != "" && reg != "" {
			regByCommit[id] = reg
		}
	}

	seen := make(map[commitKey]struct{})
	var direct []commitKey
	for _, edge := range g.GetEdges() {
		fromID := strings.ToLower(strings.TrimSpace(edge.GetFromNode().GetCommitId()))
		toID := strings.ToLower(strings.TrimSpace(edge.GetToNode().GetCommitId()))
		if fromID != commitID || toID == "" {
			continue
		}
		depReg := defaultRegistry
		if r, ok := regByCommit[toID]; ok {
			depReg = r
		}
		dk := commitKey{registry: depReg, commitID: toID}
		if _, dup := seen[dk]; dup {
			continue
		}
		seen[dk] = struct{}{}
		direct = append(direct, dk)
	}
	slices.SortFunc(direct, compareCommitKey)
	return direct
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

func compareCommitKey(a, b commitKey) int {
	if c := cmp.Compare(a.registry, b.registry); c != 0 {
		return c
	}
	return cmp.Compare(a.commitID, b.commitID)
}

// wireMaxBytes returns a Connect read limit above maxCommitBytes to allow for
// protobuf framing and commit metadata while rejecting pathologically large
// responses on the wire.
func wireMaxBytes(maxCommitBytes int64) int {
	const overhead = 1 << 20 // 1 MiB
	maxInt := int64(math.MaxInt)
	if maxCommitBytes <= 0 || maxCommitBytes >= maxInt-overhead {
		return math.MaxInt
	}
	extra := maxCommitBytes / 4
	if maxCommitBytes > maxInt-overhead-extra {
		return math.MaxInt
	}
	return int(maxCommitBytes + extra + overhead)
}
