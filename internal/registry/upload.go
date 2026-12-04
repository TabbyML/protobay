package registry

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/upstream"
	"github.com/TabbyML/protobay/internal/webhooks"
)

// LabelRefInput identifies a label scoped to the uploaded module, by ID or by name.
type LabelRefInput struct {
	ID   string
	Name string
}

// DepRefInput identifies a dependency commit on either the local registry
// (Registry == "" or matching PublicHost) or an external upstream registry (T023).
type DepRefInput struct {
	CommitID string
	Registry string
}

// UploadContent is the content of one module in an Upload request.
type UploadContent struct {
	Module           ModuleRefInput
	Files            []digest.File
	Labels           []LabelRefInput // empty = the module's default label
	SourceControlURL string
}

// UploadInput is an Upload request: the module contents plus the commit IDs or
// cross-registry dep refs of all (transitive) remote dependencies.
type UploadInput struct {
	Contents     []UploadContent
	DepCommitIDs []string
	DepRefs      []DepRefInput
}

// errConcurrentUpload is returned when another request created a commit with the
// same digest between planning and the write transaction. Upload retries it.
var errConcurrentUpload = fmt.Errorf("%w: concurrent upload created the same commit", ErrFailedPrecondition)

const maxUploadAttempts = 3

// Upload implements §7.2: it validates the contents, detects dependencies from
// .proto imports, computes B5/B4 digests, stores new commits (reusing existing
// commits with the same B5) and moves labels. It returns one commit per content
// in request order.
func (s *Service) Upload(ctx context.Context, in UploadInput) ([]storage.Commit, error) {
	p := auth.FromContext(ctx)
	if !p.Authenticated() {
		return nil, ErrUnauthenticated
	}
	if p.TokenScope == storage.TokenScopeRead {
		return nil, ErrPermissionDenied
	}
	if err := s.checkWriteRate(p); err != nil {
		return nil, err
	}
	for attempt := 1; ; attempt++ {
		commits, err := s.upload(ctx, in)
		if errors.Is(err, errConcurrentUpload) && attempt < maxUploadAttempts {
			continue
		}
		return commits, err
	}
}

type externalCommitKey struct {
	registry string
	commitID string
}

func (k externalCommitKey) String() string {
	return k.registry + "/" + k.commitID
}

func compareExternalCommitKey(a, b externalCommitKey) int {
	if c := cmp.Compare(a.registry, b.registry); c != 0 {
		return c
	}
	return cmp.Compare(a.commitID, b.commitID)
}

func normalizeRegistry(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

// uploadExternalCommit is a verified, cached commit from an upstream registry.
type uploadExternalCommit struct {
	key    externalCommitKey
	commit storage.ExternalCommit
	files  []storage.ExternalCommitFile
	deps   []storage.ExternalDep
}

func (c *uploadExternalCommit) label() string {
	if c.commit.OwnerName != "" && c.commit.ModuleName != "" {
		return c.commit.Registry + "/" + c.commit.OwnerName + "/" + c.commit.ModuleName
	}
	return c.key.String()
}

// uploadCommit is a commit participating in an upload: either one of the
// request's contents or an existing dependency commit.
type uploadCommit struct {
	commitID string
	moduleID string
	// module is set for existing dependency commits (used for read authorization).
	module storage.Module
	name   v1ModuleName
	b5     []byte
	b4     []byte
	// stored is the persisted commit for existing dependency commits (nil for contents).
	stored *storage.Commit
	// extDeps are the persisted external dependencies of stored (if any).
	extDeps []storage.ExternalDep
	// content is set for request contents.
	content *uploadContentNode
}

// uploadContentNode tracks one request content through planning.
type uploadContentNode struct {
	input  UploadContent
	module storage.Module
	files  []digest.File // sorted by path
	// directModuleIDs are the local modules (other contents or local dep commits) imported directly.
	directModuleIDs map[string]struct{}
	// directExtDeps are the external commits imported directly.
	directExtDeps map[externalCommitKey]struct{}
	// closure is the full transitive local dependency set keyed by commit ID.
	closure map[string]*uploadCommit
	// direct is the set of local commit IDs in closure that are direct deps.
	direct map[string]struct{}
	// extClosure is the full transitive external dependency set keyed by (registry, commit ID).
	extClosure map[externalCommitKey]*uploadExternalCommit
	// resolved is set once the node's commit is planned.
	resolved *uploadCommit
	commit     storage.Commit
	extDeps    []storage.ExternalDep
	isNew      bool
	labelNames []string
	yaml       []byte
	lock       []byte
}

// uploadPlanner holds the per-request state and lookup caches.
type uploadPlanner struct {
	s         *Service
	principal auth.Principal
	nodes     []*uploadContentNode
	// contentByModule maps module ID => content node.
	contentByModule map[string]*uploadContentNode
	// depByModule maps local module ID => explicitly requested local dep commit.
	depByModule map[string]*uploadCommit
	// commits caches loaded local dep commits by commit ID.
	commits map[string]*uploadCommit
	// requestedExtDeps holds explicitly requested external deps from DepRefs.
	requestedExtDeps map[externalCommitKey]*uploadExternalCommit
	// extCommits caches loaded external commits (both direct and transitive).
	extCommits map[externalCommitKey]*uploadExternalCommit
	// extDepByModule maps "registry/owner/module" => commit key for conflict detection.
	extDepByModule map[string]externalCommitKey
	// owners caches owners by owner ID.
	owners map[string]storage.Owner
}

func (s *Service) upload(ctx context.Context, in UploadInput) ([]storage.Commit, error) {
	p := auth.FromContext(ctx)
	if !p.Authenticated() {
		return nil, ErrUnauthenticated
	}
	if len(in.Contents) == 0 {
		return nil, invalidArgumentf("at least one content is required")
	}
	pl := &uploadPlanner{
		s:                s,
		principal:        p,
		contentByModule:  make(map[string]*uploadContentNode),
		depByModule:      make(map[string]*uploadCommit),
		commits:          make(map[string]*uploadCommit),
		requestedExtDeps: make(map[externalCommitKey]*uploadExternalCommit),
		extCommits:       make(map[externalCommitKey]*uploadExternalCommit),
		extDepByModule:   make(map[string]externalCommitKey),
		owners:           make(map[string]storage.Owner),
	}
	if err := pl.loadContents(ctx, in.Contents); err != nil {
		return nil, err
	}
	if err := pl.loadDeps(ctx, in.DepCommitIDs, in.DepRefs); err != nil {
		return nil, err
	}
	if err := pl.detectDirectDeps(); err != nil {
		return nil, err
	}
	order, err := pl.topologicalOrder()
	if err != nil {
		return nil, err
	}
	for _, n := range order {
		if err := pl.planCommit(ctx, n); err != nil {
			return nil, err
		}
	}
	if err := pl.putBlobs(ctx, order); err != nil {
		return nil, err
	}
	if err := pl.write(ctx, order); err != nil {
		return nil, err
	}
	if s.opts.Webhooks != nil {
		actor := auditActor(pl.principal)
		for _, n := range pl.nodes {
			if !n.isNew {
				continue
			}
			s.opts.Webhooks.Emit(webhooks.Event{
				Event:     webhooks.EventCommitPushed,
				Timestamp: n.commit.CreateTime,
				Registry:  s.opts.PublicHost,
				OwnerID:   n.module.OwnerID,
				ModuleID:  n.module.ID,
				Owner:     n.resolved.name.Owner,
				Module:    n.module.Name,
				CommitID:  n.commit.ID,
				B5Digest:  digest.String(digest.TypeB5, n.commit.B5Digest),
				Label:     strings.Join(n.labelNames, ","),
				Actor:     actor,
			})
		}
	}
	out := make([]storage.Commit, len(pl.nodes))
	for i, n := range pl.nodes {
		out[i] = n.commit
	}
	return out, nil
}

// loadContents resolves each content's module, checks write access and validates its files (§7.2 steps 1–2).
func (pl *uploadPlanner) loadContents(ctx context.Context, contents []UploadContent) error {
	for _, c := range contents {
		m, err := pl.s.ResolveModuleRef(ctx, c.Module)
		if err != nil {
			return err
		}
		if err := pl.s.CheckModuleWrite(ctx, m); err != nil {
			return fmt.Errorf("module %s: %w", c.Module, err)
		}
		if _, dup := pl.contentByModule[m.ID]; dup {
			return invalidArgumentf("module %s appears in more than one content", c.Module)
		}
		files, err := validateUploadFiles(c.Module, c.Files)
		if err != nil {
			return err
		}
		for _, l := range c.Labels {
			if (l.ID == "") == (l.Name == "") {
				return invalidArgumentf("module %s: label ref requires exactly one of id or name", c.Module)
			}
		}
		if err := validateHTTPURL(c.SourceControlURL); err != nil {
			return err
		}
		ownerName, err := pl.ownerName(ctx, m.OwnerID)
		if err != nil {
			return err
		}
		n := &uploadContentNode{
			input:           c,
			module:          m,
			files:           files,
			directModuleIDs: make(map[string]struct{}),
			directExtDeps:   make(map[externalCommitKey]struct{}),
		}
		n.resolved = &uploadCommit{
			moduleID: m.ID,
			name:     v1ModuleName{Owner: ownerName, Module: m.Name},
			content:  n,
		}
		pl.nodes = append(pl.nodes, n)
		pl.contentByModule[m.ID] = n
	}
	return nil
}

// validateUploadFiles enforces §4.1 and returns the files sorted by path.
func validateUploadFiles(ref ModuleRefInput, files []digest.File) ([]digest.File, error) {
	sorted := slices.Clone(files)
	slices.SortFunc(sorted, func(a, b digest.File) int { return cmp.Compare(a.Path, b.Path) })
	hasProto := false
	for i, f := range sorted {
		if err := digest.ValidatePath(f.Path); err != nil {
			return nil, invalidArgumentf("module %s: invalid file path %q", ref, f.Path)
		}
		fileType, ok := digest.FileTypeForPath(f.Path)
		if !ok {
			return nil, invalidArgumentf("module %s: file %q is not allowed (only .proto files, LICENSE, and buf.md/README.md/README.markdown)", ref, f.Path)
		}
		if storage.FileType(fileType) == storage.FileTypeProto {
			hasProto = true
		}
		if i > 0 && sorted[i-1].Path == f.Path {
			return nil, invalidArgumentf("module %s: duplicate file path %q", ref, f.Path)
		}
	}
	if !hasProto {
		return nil, invalidArgumentf("module %s: at least one .proto file is required", ref)
	}
	return sorted, nil
}

// loadDeps loads the requested local and external dependency commits (§7.2 step 3, T023).
func (pl *uploadPlanner) loadDeps(ctx context.Context, ids []string, refs []DepRefInput) error {
	for _, raw := range ids {
		if err := pl.loadLocalDep(ctx, raw); err != nil {
			return err
		}
	}
	localHost := normalizeRegistry(pl.s.opts.PublicHost)
	for _, ref := range refs {
		reg := normalizeRegistry(ref.Registry)
		if reg == "" || strings.EqualFold(reg, localHost) {
			if err := pl.loadLocalDep(ctx, ref.CommitID); err != nil {
				return err
			}
			continue
		}
		if err := pl.loadExternalDep(ctx, reg, ref.CommitID); err != nil {
			return err
		}
	}
	return nil
}

func (pl *uploadPlanner) loadLocalDep(ctx context.Context, raw string) error {
	id, err := NormalizeCommitID(raw)
	if err != nil {
		return err
	}
	dep, err := pl.loadCommit(ctx, id)
	if err != nil {
		return err
	}
	if err := pl.s.CheckModuleRead(ctx, dep.module); err != nil {
		return fmt.Errorf("dep commit %s: %w", id, err)
	}
	if _, ok := pl.contentByModule[dep.moduleID]; ok {
		return invalidArgumentf("dep commit %s belongs to module %s/%s which is also being uploaded", id, dep.name.Owner, dep.name.Module)
	}
	if existing, ok := pl.depByModule[dep.moduleID]; ok {
		if existing.commitID != id {
			return invalidArgumentf("dep commits %s and %s belong to the same module %s/%s", existing.commitID, id, dep.name.Owner, dep.name.Module)
		}
		return nil
	}
	pl.depByModule[dep.moduleID] = dep
	return nil
}

func (pl *uploadPlanner) loadExternalDep(ctx context.Context, registry, rawCommitID string) error {
	id, err := NormalizeCommitID(rawCommitID)
	if err != nil {
		return err
	}
	key := externalCommitKey{registry: registry, commitID: id}
	if _, ok := pl.requestedExtDeps[key]; ok {
		return nil
	}
	if pl.s.opts.ExternalFetcher == nil {
		return fmt.Errorf("%w: cross-registry dependency on %q requires registry.upstreams.enabled", upstream.ErrUpstreamsDisabled, registry)
	}
	ec, files, deps, err := pl.s.opts.ExternalFetcher.FetchCommit(ctx, registry, id)
	if err != nil {
		return fmt.Errorf("external dep %s: %w", key, err)
	}
	uec := &uploadExternalCommit{
		key:    key,
		commit: ec,
		files:  files,
		deps:   deps,
	}
	if ec.OwnerName != "" && ec.ModuleName != "" {
		modKey := ec.Registry + "/" + ec.OwnerName + "/" + ec.ModuleName
		if existing, ok := pl.extDepByModule[modKey]; ok && existing != key {
			return invalidArgumentf("external dep commits %s and %s belong to the same module %s", existing.commitID, key.commitID, modKey)
		}
		pl.extDepByModule[modKey] = key
	}
	pl.extCommits[key] = uec
	pl.requestedExtDeps[key] = uec
	for _, td := range deps {
		if _, err := pl.loadExternalCommitFromCache(ctx, td.Registry, td.CommitID); err != nil {
			return err
		}
	}
	return nil
}

// loadExternalCommitFromCache loads (and caches) an already-cached external
// commit and its transitive external deps from MetadataStore (0 network calls).
func (pl *uploadPlanner) loadExternalCommitFromCache(ctx context.Context, registry, commitID string) (*uploadExternalCommit, error) {
	key := externalCommitKey{
		registry: normalizeRegistry(registry),
		commitID: strings.ToLower(strings.TrimSpace(commitID)),
	}
	if ec, ok := pl.extCommits[key]; ok {
		return ec, nil
	}
	c, files, deps, err := pl.s.meta.GetExternalCommit(ctx, key.registry, key.commitID)
	if err != nil {
		return nil, fmt.Errorf("external dep commit %s: %w", key, err)
	}
	uec := &uploadExternalCommit{
		key:    key,
		commit: c,
		files:  files,
		deps:   deps,
	}
	pl.extCommits[key] = uec
	for _, td := range deps {
		if _, err := pl.loadExternalCommitFromCache(ctx, td.Registry, td.CommitID); err != nil {
			return nil, err
		}
	}
	return uec, nil
}

// loadCommit loads (and caches) an existing local commit with its module name
// and any persisted external dependencies.
func (pl *uploadPlanner) loadCommit(ctx context.Context, id string) (*uploadCommit, error) {
	if c, ok := pl.commits[id]; ok {
		return c, nil
	}
	c, err := pl.s.meta.GetCommit(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("dep commit %s: %w", id, err)
	}
	m, err := pl.s.meta.GetModuleByID(ctx, c.ModuleID)
	if err != nil {
		return nil, fmt.Errorf("dep commit %s module: %w", id, err)
	}
	ownerName, err := pl.ownerName(ctx, m.OwnerID)
	if err != nil {
		return nil, err
	}
	extDeps, err := pl.s.meta.ListCommitExternalDeps(ctx, c.ID)
	if err != nil {
		return nil, fmt.Errorf("dep commit %s external deps: %w", id, err)
	}
	uc := &uploadCommit{
		commitID: c.ID,
		moduleID: c.ModuleID,
		module:   m,
		name:     v1ModuleName{Owner: ownerName, Module: m.Name},
		b5:       c.B5Digest,
		b4:       c.B4Digest,
		stored:   &c,
		extDeps:  extDeps,
	}
	pl.commits[id] = uc
	return uc, nil
}

func (pl *uploadPlanner) owner(ctx context.Context, meta storage.MetadataStore, ownerID string) (storage.Owner, error) {
	if o, ok := pl.owners[ownerID]; ok {
		return o, nil
	}
	o, err := meta.GetOwnerByID(ctx, ownerID)
	if err != nil {
		return storage.Owner{}, fmt.Errorf("owner %s: %w", ownerID, err)
	}
	pl.owners[ownerID] = o
	return o, nil
}

func (pl *uploadPlanner) ownerName(ctx context.Context, ownerID string) (string, error) {
	o, err := pl.owner(ctx, pl.s.meta, ownerID)
	if err != nil {
		return "", err
	}
	return o.Name, nil
}

// detectDirectDeps builds the path index and resolves each content's imports
// to direct local or external dependencies (§7.2 steps 4–5, T023).
func (pl *uploadPlanner) detectDirectDeps() error {
	type depProvider struct {
		localModuleID string
		external      externalCommitKey
	}
	pathOwner := make(map[string]depProvider)
	providerLabel := func(p depProvider) string {
		if p.localModuleID != "" {
			if n, ok := pl.contentByModule[p.localModuleID]; ok {
				return n.resolved.name.Owner + "/" + n.resolved.name.Module
			}
			d := pl.depByModule[p.localModuleID]
			return d.name.Owner + "/" + d.name.Module
		}
		return pl.requestedExtDeps[p.external].label()
	}
	// Only .proto files form the import namespace; every module may carry its
	// own LICENSE and README.md, so those paths never conflict.
	addPath := func(path string, p depProvider) error {
		if !strings.HasSuffix(path, ".proto") {
			return nil
		}
		if other, ok := pathOwner[path]; ok && other != p {
			return invalidArgumentf("file %q is provided by both %s and %s", path, providerLabel(other), providerLabel(p))
		}
		pathOwner[path] = p
		return nil
	}
	for _, n := range pl.nodes {
		for _, f := range n.files {
			if err := addPath(f.Path, depProvider{localModuleID: n.module.ID}); err != nil {
				return err
			}
		}
	}
	for _, moduleID := range sortedKeys(pl.depByModule) {
		for _, f := range pl.depByModule[moduleID].stored.Files {
			if err := addPath(f.Path, depProvider{localModuleID: moduleID}); err != nil {
				return err
			}
		}
	}
	for _, ek := range sortedExtKeys(pl.requestedExtDeps) {
		for _, f := range pl.requestedExtDeps[ek].files {
			if err := addPath(f.Path, depProvider{external: ek}); err != nil {
				return err
			}
		}
	}

	for _, n := range pl.nodes {
		for _, f := range n.files {
			if !strings.HasSuffix(f.Path, ".proto") {
				continue
			}
			imports, err := parseImports(f.Path, f.Content)
			if err != nil {
				return err
			}
			for _, imp := range imports {
				provider, ok := pathOwner[imp]
				switch {
				case ok && provider.localModuleID == n.module.ID:
				case ok && provider.localModuleID != "":
					n.directModuleIDs[provider.localModuleID] = struct{}{}
				case ok:
					n.directExtDeps[provider.external] = struct{}{}
				case strings.HasPrefix(imp, "google/protobuf/") && strings.HasSuffix(imp, ".proto"):
					// Well-known type provided by the compiler.
				default:
					return invalidArgumentf("module %s: unresolved import %q in %s", n.input.Module, imp, f.Path)
				}
			}
		}
	}
	return nil
}

// topologicalOrder orders contents so that each content follows the contents it
// imports. A cycle between contents is InvalidArgument.
func (pl *uploadPlanner) topologicalOrder() ([]*uploadContentNode, error) {
	const (
		unvisited = iota
		visiting
		done
	)
	state := make(map[*uploadContentNode]int)
	var order []*uploadContentNode
	var visit func(n *uploadContentNode) error
	visit = func(n *uploadContentNode) error {
		switch state[n] {
		case visiting:
			return invalidArgumentf("import cycle between uploaded modules involving %s", n.input.Module)
		case done:
			return nil
		}
		state[n] = visiting
		for _, moduleID := range sortedKeys(n.directModuleIDs) {
			if dep, ok := pl.contentByModule[moduleID]; ok {
				if err := visit(dep); err != nil {
					return err
				}
			}
		}
		state[n] = done
		order = append(order, n)
		return nil
	}
	for _, n := range pl.nodes {
		if err := visit(n); err != nil {
			return nil, err
		}
	}
	return order, nil
}

// planCommit computes the dependency closure and digests of n and decides whether
// an existing commit is reused (§7.2 steps 6–8). Dependencies of n must already be planned.
func (pl *uploadPlanner) planCommit(ctx context.Context, n *uploadContentNode) error {
	if err := pl.computeClosure(ctx, n); err != nil {
		return err
	}
	depB5 := make([][]byte, 0, len(n.closure)+len(n.extClosure))
	for _, id := range sortedKeys(n.closure) {
		depB5 = append(depB5, n.closure[id].b5)
	}
	for _, ek := range sortedExtKeys(n.extClosure) {
		depB5 = append(depB5, n.extClosure[ek].commit.B5Digest)
	}
	b5, err := digest.B5(n.files, depB5)
	if err != nil {
		return invalidArgumentf("module %s: %v", n.input.Module, err)
	}
	if pl.s.opts.ValidateOnUpload && pl.s.opts.Compiler != nil {
		depFiles, err := pl.closureFiles(ctx, n)
		if err != nil {
			return err
		}
		if err := pl.s.opts.Compiler.Validate(ctx, n.files, depFiles); err != nil {
			return invalidArgumentf("module %s: %v", n.input.Module, err)
		}
	}

	r := n.resolved
	r.b5 = b5
	existing, err := pl.s.meta.GetCommitByDigest(ctx, n.module.ID, b5)
	switch {
	case err == nil:
		r.commitID = existing.ID
		r.b4 = existing.B4Digest
		n.commit = existing
		return nil
	case !errors.Is(err, storage.ErrNotFound):
		return err
	}

	r.commitID = storage.NewID()
	var directNames []v1ModuleName
	lockDeps := make([]v1LockDep, 0, len(n.closure)+len(n.extClosure))
	deps := make([]storage.CommitDep, 0, len(n.closure))
	for _, id := range sortedKeys(n.closure) {
		dep := n.closure[id]
		_, direct := n.direct[id]
		if direct {
			directNames = append(directNames, dep.name)
		}
		lockDeps = append(lockDeps, v1LockDep{Name: dep.name, CommitID: dep.commitID, B4: dep.b4})
		deps = append(deps, storage.CommitDep{CommitID: id, Direct: direct})
	}
	extDeps := make([]storage.ExternalDep, 0, len(n.extClosure))
	for _, ek := range sortedExtKeys(n.extClosure) {
		ec := n.extClosure[ek]
		_, direct := n.directExtDeps[ek]
		extName := v1ModuleName{
			Registry: ec.commit.Registry,
			Owner:    ec.commit.OwnerName,
			Module:   ec.commit.ModuleName,
		}
		if direct && ec.commit.OwnerName != "" && ec.commit.ModuleName != "" {
			directNames = append(directNames, extName)
		}
		lockDeps = append(lockDeps, v1LockDep{
			Registry: ec.commit.Registry,
			Name:     extName,
			CommitID: ec.commit.CommitID,
			B5:       ec.commit.B5Digest,
		})
		extDeps = append(extDeps, storage.ExternalDep{
			Registry: ec.commit.Registry,
			CommitID: ec.commit.CommitID,
			Direct:   direct,
		})
	}
	n.extDeps = extDeps
	n.yaml = synthesizeV1BufYAML(pl.s.opts.PublicHost, r.name, directNames)
	n.lock = synthesizeV1BufLock(pl.s.opts.PublicHost, lockDeps)
	yamlFile := &digest.File{Path: "buf.yaml", Content: n.yaml}
	var lockFile *digest.File
	var lockDigest []byte
	if n.lock != nil {
		lockFile = &digest.File{Path: "buf.lock", Content: n.lock}
		lockDigest = digest.Shake256(n.lock)
	}
	b4, err := digest.B4(n.files, yamlFile, lockFile)
	if err != nil {
		return invalidArgumentf("module %s: %v", n.input.Module, err)
	}
	r.b4 = b4

	files := make([]storage.CommitFile, len(n.files))
	for i, f := range n.files {
		fileType, _ := digest.FileTypeForPath(f.Path)
		files[i] = storage.CommitFile{
			Path:      f.Path,
			Type:      storage.FileType(fileType),
			Digest:    digest.Shake256(f.Content),
			SizeBytes: int64(len(f.Content)),
		}
	}
	n.isNew = true
	n.commit = storage.Commit{
		ID:               r.commitID,
		OwnerID:          n.module.OwnerID,
		ModuleID:         n.module.ID,
		B5Digest:         b5,
		B4Digest:         b4,
		V1BufYAMLDigest:  digest.Shake256(n.yaml),
		V1BufLockDigest:  lockDigest,
		CreatedByUserID:  pl.principal.UserID,
		SourceControlURL: n.input.SourceControlURL,
		CreateTime:       pl.s.timestamp(),
		Files:            files,
		Deps:             deps,
	}
	return nil
}

// computeClosure fills n.closure, n.direct, and n.extClosure from n's direct deps.
func (pl *uploadPlanner) computeClosure(ctx context.Context, n *uploadContentNode) error {
	n.closure = make(map[string]*uploadCommit)
	n.direct = make(map[string]struct{})
	n.extClosure = make(map[externalCommitKey]*uploadExternalCommit)

	var addExt func(reg, commitID string) error
	addExt = func(reg, commitID string) error {
		ek := externalCommitKey{
			registry: normalizeRegistry(reg),
			commitID: strings.ToLower(strings.TrimSpace(commitID)),
		}
		if _, ok := n.extClosure[ek]; ok {
			return nil
		}
		ec, err := pl.loadExternalCommitFromCache(ctx, ek.registry, ek.commitID)
		if err != nil {
			return err
		}
		n.extClosure[ek] = ec
		for _, td := range ec.deps {
			if err := addExt(td.Registry, td.CommitID); err != nil {
				return err
			}
		}
		return nil
	}

	for _, moduleID := range sortedKeys(n.directModuleIDs) {
		if dep, ok := pl.contentByModule[moduleID]; ok {
			n.closure[dep.resolved.commitID] = dep.resolved
			n.direct[dep.resolved.commitID] = struct{}{}
			for id, c := range dep.closure {
				n.closure[id] = c
			}
			for ek, ec := range dep.extClosure {
				n.extClosure[ek] = ec
			}
			continue
		}
		dep := pl.depByModule[moduleID]
		n.closure[dep.commitID] = dep
		n.direct[dep.commitID] = struct{}{}
		for _, d := range dep.stored.Deps {
			c, err := pl.loadCommit(ctx, d.CommitID)
			if err != nil {
				return err
			}
			n.closure[c.commitID] = c
		}
		for _, ed := range dep.extDeps {
			if err := addExt(ed.Registry, ed.CommitID); err != nil {
				return err
			}
		}
	}
	for _, ek := range sortedExtKeys(n.directExtDeps) {
		if err := addExt(ek.registry, ek.commitID); err != nil {
			return err
		}
	}

	modules := make(map[string]string, len(n.closure)) // module ID => commit ID
	for _, id := range sortedKeys(n.closure) {
		c := n.closure[id]
		if c.moduleID == n.module.ID {
			return invalidArgumentf("module %s depends on itself through commit %s", n.input.Module, id)
		}
		if other, ok := modules[c.moduleID]; ok {
			return invalidArgumentf("module %s depends on two commits (%s, %s) of module %s/%s", n.input.Module, other, id, c.name.Owner, c.name.Module)
		}
		modules[c.moduleID] = id
	}
	extModules := make(map[string]string, len(n.extClosure)) // "registry/owner/module" => commit ID
	for _, ek := range sortedExtKeys(n.extClosure) {
		ec := n.extClosure[ek]
		if ec.commit.OwnerName == "" || ec.commit.ModuleName == "" {
			continue
		}
		modKey := ec.commit.Registry + "/" + ec.commit.OwnerName + "/" + ec.commit.ModuleName
		if other, ok := extModules[modKey]; ok {
			return invalidArgumentf("module %s depends on two commits (%s, %s) of external module %s", n.input.Module, other, ek.commitID, modKey)
		}
		extModules[modKey] = ek.commitID
	}
	return nil
}

// closureFiles returns the files of every local and external commit in n's
// dependency closure (for Compiler.Validate).
func (pl *uploadPlanner) closureFiles(ctx context.Context, n *uploadContentNode) ([]digest.File, error) {
	var out []digest.File
	for _, id := range sortedKeys(n.closure) {
		c := n.closure[id]
		if c.content != nil {
			out = append(out, c.content.files...)
			continue
		}
		for _, f := range c.stored.Files {
			content, err := pl.s.blobs.Get(ctx, hex.EncodeToString(f.Digest))
			if err != nil {
				return nil, fmt.Errorf("dep commit %s file %s: %w", id, f.Path, err)
			}
			out = append(out, digest.File{Path: f.Path, Content: content})
		}
	}
	for _, ek := range sortedExtKeys(n.extClosure) {
		ec := n.extClosure[ek]
		for _, f := range ec.files {
			if f.Type != storage.FileTypeProto {
				continue
			}
			content, err := pl.s.blobs.Get(ctx, hex.EncodeToString(f.Digest))
			if err != nil {
				return nil, fmt.Errorf("external dep commit %s file %s: %w", ek, f.Path, err)
			}
			out = append(out, digest.File{Path: f.Path, Content: content})
		}
	}
	return out, nil
}

// putBlobs stores the file contents and synthesized v1 files of new commits.
func (pl *uploadPlanner) putBlobs(ctx context.Context, order []*uploadContentNode) error {
	put := func(content []byte) error {
		return pl.s.blobs.Put(ctx, hex.EncodeToString(digest.Shake256(content)), content)
	}
	for _, n := range order {
		if !n.isNew {
			continue
		}
		for _, f := range n.files {
			if err := put(f.Content); err != nil {
				return fmt.Errorf("store blob %s: %w", f.Path, err)
			}
		}
		if err := put(n.yaml); err != nil {
			return fmt.Errorf("store buf.yaml: %w", err)
		}
		if n.lock != nil {
			if err := put(n.lock); err != nil {
				return fmt.Errorf("store buf.lock: %w", err)
			}
		}
	}
	return nil
}

// write creates new commits and moves labels in one transaction (§7.2 steps 8–10).
func (pl *uploadPlanner) write(ctx context.Context, order []*uploadContentNode) error {
	now := pl.s.timestamp()
	maxBytes := pl.s.opts.Quotas.MaxStoredBytesPerUser
	return pl.s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		var (
			userOwners  []string
			beforeBytes map[string]int64
		)
		if maxBytes > 0 {
			beforeBytes = make(map[string]int64)
			for _, n := range order {
				if !n.isNew {
					continue
				}
				owner, err := pl.owner(ctx, tx, n.module.OwnerID)
				if err != nil {
					return err
				}
				if owner.Kind != storage.OwnerKindUser {
					continue
				}
				if _, seen := beforeBytes[owner.ID]; seen {
					continue
				}
				used, err := tx.SumStoredBytesByOwner(ctx, owner.ID)
				if err != nil {
					return fmt.Errorf("sum stored bytes for owner %s: %w", owner.ID, err)
				}
				beforeBytes[owner.ID] = used
				userOwners = append(userOwners, owner.ID)
			}
		}

		for _, n := range order {
			if n.isNew {
				if err := tx.CreateCommit(ctx, n.commit); err != nil {
					if errors.Is(err, storage.ErrAlreadyExists) {
						return errConcurrentUpload
					}
					return fmt.Errorf("create commit for %s: %w", n.input.Module, err)
				}
				if len(n.extDeps) > 0 {
					if err := tx.PutCommitExternalDeps(ctx, n.commit.ID, n.extDeps); err != nil {
						return fmt.Errorf("create external deps for %s: %w", n.input.Module, err)
					}
				}
			}
			labelNames, err := uploadLabelNames(ctx, tx, n)
			if err != nil {
				return err
			}
			n.labelNames = labelNames
			for _, name := range labelNames {
				if _, err := tx.UpsertLabel(ctx, n.module.ID, name, n.commit.ID, pl.principal.UserID, now); err != nil {
					return fmt.Errorf("label %q of %s: %w", name, n.input.Module, err)
				}
			}
		}

		// T026: enforce per-user stored-bytes quota atomically inside the write
		// transaction before committing. Returning an error rolls back all commit
		// and label writes from this upload.
		for _, ownerID := range userOwners {
			after, err := tx.SumStoredBytesByOwner(ctx, ownerID)
			if err != nil {
				return fmt.Errorf("sum stored bytes for owner %s: %w", ownerID, err)
			}
			if after > maxBytes {
				before := beforeBytes[ownerID]
				delta := max(after-before, 0)
				return &QuotaExceededError{
					Resource: "stored_bytes",
					Current:  before,
					Delta:    delta,
					Limit:    maxBytes,
				}
			}
		}
		return nil
	})
}

// uploadLabelNames resolves a content's scoped label refs to label names
// (default label when none are given).
func uploadLabelNames(ctx context.Context, tx storage.MetadataStore, n *uploadContentNode) ([]string, error) {
	if len(n.input.Labels) == 0 {
		return []string{n.module.DefaultLabelName}, nil
	}
	names := make([]string, 0, len(n.input.Labels))
	for _, l := range n.input.Labels {
		if l.Name != "" {
			names = append(names, l.Name)
			continue
		}
		label, err := tx.GetLabelByID(ctx, l.ID)
		if err != nil {
			return nil, fmt.Errorf("label %q: %w", l.ID, err)
		}
		if label.ModuleID != n.module.ID {
			return nil, invalidArgumentf("label %q does not belong to module %s", l.ID, n.input.Module)
		}
		names = append(names, label.Name)
	}
	return names, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func sortedExtKeys[V any](m map[externalCommitKey]V) []externalCommitKey {
	keys := make([]externalCommitKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareExternalCommitKey)
	return keys
}
