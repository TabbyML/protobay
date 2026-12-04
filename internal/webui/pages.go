package webui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/compiler"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/webui/apidoc"
)

// maxListed caps directory and owner listings (pages of 250 are fetched until reached).
const maxListed = 1000

// commitsPageSize is the page size of the commit list and label history.
const commitsPageSize = 50

// ---- directory ----

type moduleRow struct {
	Owner       string
	Name        string
	Description string
	Private     bool
	Deprecated  bool
	Created     string
}

type homeData struct {
	SignedIn      bool
	Username      string
	ShowUsers     bool
	MyModules     []moduleRow
	Organizations []storage.Owner
	Users         []storage.Owner
	Modules       []moduleRow
}

func (h *Handler) homePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	data := homeData{
		SignedIn:  p.Authenticated(),
		Username:  p.Username,
		ShowUsers: p.Authenticated() && p.Admin,
	}
	page := storage.Page{Size: 250}
	for len(data.Organizations) < maxListed {
		orgs, next, err := h.reg.ListOrganizations(ctx, registry.ListOrganizationsInput{Page: page})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		data.Organizations = append(data.Organizations, orgs...)
		if next == "" {
			break
		}
		page.Token = next
	}
	if data.ShowUsers {
		page = storage.Page{Size: 250}
		for len(data.Users) < maxListed {
			users, next, err := h.meta.ListOwners(ctx, storage.ListOwnersQuery{Kind: storage.OwnerKindUser, Page: page})
			if err != nil {
				h.fail(w, r, err)
				return
			}
			data.Users = append(data.Users, users...)
			if next == "" {
				break
			}
			page.Token = next
		}
	}
	if p.Authenticated() {
		myMods, _, err := h.reg.ListModules(ctx, registry.ListModulesInput{
			Owners: []registry.OwnerRefInput{{ID: p.UserID}},
			Page:   storage.Page{Size: 20},
			Desc:   true,
		})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		for _, m := range myMods {
			data.MyModules = append(data.MyModules, moduleRow{
				Owner:       p.Username,
				Name:        m.Name,
				Description: m.Description,
				Private:     m.Visibility != storage.VisibilityPublic,
				Deprecated:  m.State == storage.ModuleStateDeprecated,
				Created:     fmtTime(m.CreateTime),
			})
		}
	}
	mods, _, err := h.reg.ListModules(ctx, registry.ListModulesInput{Page: storage.Page{Size: 50}, Desc: true})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	owners := ownerNames{h: h}
	for _, m := range mods {
		row, err := owners.moduleRow(ctx, m)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		data.Modules = append(data.Modules, row)
	}
	h.render(w, r, http.StatusOK, "home", h.opts.Title, data)
}

// ownerNames resolves and caches owner names by ID for one request.
type ownerNames struct {
	h     *Handler
	names map[string]string
}

func (o *ownerNames) name(ctx context.Context, id string) (string, error) {
	if n, ok := o.names[id]; ok {
		return n, nil
	}
	owner, err := o.h.reg.ResolveOwnerRef(ctx, registry.OwnerRefInput{ID: id})
	if err != nil {
		return "", err
	}
	if o.names == nil {
		o.names = map[string]string{}
	}
	o.names[id] = owner.Name
	return owner.Name, nil
}

func (o *ownerNames) moduleRow(ctx context.Context, m storage.Module) (moduleRow, error) {
	name, err := o.name(ctx, m.OwnerID)
	if err != nil {
		return moduleRow{}, err
	}
	return moduleRow{
		Owner:       name,
		Name:        m.Name,
		Description: m.Description,
		Private:     m.Visibility != storage.VisibilityPublic,
		Deprecated:  m.State == storage.ModuleStateDeprecated,
		Created:     fmtTime(m.CreateTime),
	}, nil
}

// ---- owner ----

type memberRow struct {
	Username string
	Role     string
}

type ownerData struct {
	Owner     storage.Owner
	IsOrg     bool
	CanManage bool
	Modules   []moduleRow
	Members   []memberRow
}

func (h *Handler) ownerPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	owners, err := h.reg.GetOwners(ctx, []registry.OwnerRefInput{{Name: r.PathValue("owner")}})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	data := ownerData{Owner: owners[0], IsOrg: owners[0].Kind == storage.OwnerKindOrganization}
	page := storage.Page{Size: 250}
	for len(data.Modules) < maxListed {
		mods, next, err := h.reg.ListModules(ctx, registry.ListModulesInput{
			Owners: []registry.OwnerRefInput{{ID: data.Owner.ID}},
			Page:   page,
		})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		for _, m := range mods {
			data.Modules = append(data.Modules, moduleRow{
				Owner:       data.Owner.Name,
				Name:        m.Name,
				Description: m.Description,
				Private:     m.Visibility != storage.VisibilityPublic,
				Deprecated:  m.State == storage.ModuleStateDeprecated,
				Created:     fmtTime(m.CreateTime),
			})
		}
		if next == "" {
			break
		}
		page.Token = next
	}
	if data.IsOrg {
		members, err := h.reg.ListOrgMembers(ctx, registry.OwnerRefInput{ID: data.Owner.ID})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		p := auth.FromContext(ctx)
		var role storage.OrgRole
		for _, m := range members {
			if p.Authenticated() && m.UserID == p.UserID {
				role = m.Role
			}
			roleName := "member"
			if m.Role == storage.OrgRoleOwner {
				roleName = "owner"
			}
			data.Members = append(data.Members, memberRow{Username: m.Username, Role: roleName})
		}
		if p.Authenticated() {
			data.CanManage = auth.CanManageOrg(p, data.Owner.ID, role) == nil
		}
	}
	h.render(w, r, http.StatusOK, "owner", data.Owner.Name, data)
}

// ---- module header shared by module pages ----

// moduleHeader is the module title block and tab bar.
type moduleHeader struct {
	Owner        string
	Name         string
	Description  string
	URL          string
	Private      bool
	Deprecated   bool
	DefaultLabel string
	Tab          string
	// Ref is the label or commit the Docs/Files/Deps tabs link to.
	Ref      string
	CanWrite bool
}

// loadModule resolves {owner}/{module} with a read check (via GetModules).
func (h *Handler) loadModule(r *http.Request, tab string) (storage.Module, moduleHeader, error) {
	ctx := r.Context()
	mods, err := h.reg.GetModules(ctx, []registry.ModuleRefInput{{Owner: r.PathValue("owner"), Module: r.PathValue("module")}})
	if err != nil {
		return storage.Module{}, moduleHeader{}, err
	}
	m := mods[0]
	owner, err := h.reg.ResolveOwnerRef(ctx, registry.OwnerRefInput{ID: m.OwnerID})
	if err != nil {
		return storage.Module{}, moduleHeader{}, err
	}
	ref := r.PathValue("ref")
	if ref == "" {
		ref = m.DefaultLabelName
	}
	p := auth.FromContext(ctx)
	canWrite := p.Authenticated() && h.reg.CheckModuleWrite(ctx, m) == nil
	return m, moduleHeader{
		Owner:        owner.Name,
		Name:         m.Name,
		Description:  m.Description,
		URL:          m.URL,
		Private:      m.Visibility != storage.VisibilityPublic,
		Deprecated:   m.State == storage.ModuleStateDeprecated,
		DefaultLabel: m.DefaultLabelName,
		Tab:          tab,
		Ref:          ref,
		CanWrite:     canWrite,
	}, nil
}

// fullName is "<host>/<owner>/<module>".
func (h *Handler) fullName(hdr moduleHeader) string {
	return h.opts.PublicHost + "/" + hdr.Owner + "/" + hdr.Name
}

// ---- module overview ----

type moduleData struct {
	Header     moduleHeader
	FullName   string
	Commit     *storage.Commit
	Labels     []string // labels pointing at Commit
	DocName    string
	Doc        string
	License    string
	Tree       *treeNode
	FileCount  int
	BufYAMLDep string
	ExportCmd  string
	PushYAML   string
}

func (h *Handler) modulePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m, hdr, err := h.loadModule(r, "overview")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	full := h.fullName(hdr)
	data := moduleData{
		Header:     hdr,
		FullName:   full,
		BufYAMLDep: "version: v2\ndeps:\n  - " + full + "\n",
		ExportCmd:  "buf export " + full + " --output ./" + hdr.Name,
		PushYAML:   "version: v2\nmodules:\n  - path: .\n    name: " + full + "\n",
	}
	c, err := h.reg.ResolveCommit(ctx, registry.ResourceRefInput{ID: m.ID})
	switch {
	case errors.Is(err, storage.ErrNotFound):
		// No commit on the default label yet.
	case err != nil:
		h.fail(w, r, err)
		return
	default:
		data.Commit = &c
		data.Tree = buildTree(c.Files, "", filesBase(hdr.Owner, hdr.Name, hdr.Ref))
		data.FileCount = len(c.Files)
		labels, _, err := h.reg.ListLabels(ctx, registry.ListLabelsInput{
			Resource: registry.ResourceRefInput{ID: c.ID}, Page: storage.Page{Size: 250},
		})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		for _, l := range labels {
			data.Labels = append(data.Labels, l.Name)
		}
		contents, err := h.reg.Download(ctx, []registry.DownloadInput{{
			Resource:  registry.ResourceRefInput{ID: c.ID},
			FileTypes: []storage.FileType{storage.FileTypeDoc, storage.FileTypeLicense},
		}})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		docRank := map[string]int{"README.md": 1, "README.markdown": 2, "buf.md": 3}
		for _, f := range contents[0].Files {
			if f.Path == "LICENSE" {
				data.License = string(f.Content)
				continue
			}
			if rank, ok := docRank[f.Path]; ok && (data.DocName == "" || rank < docRank[data.DocName]) {
				data.DocName, data.Doc = f.Path, string(f.Content)
			}
		}
	}
	h.render(w, r, http.StatusOK, "module", hdr.Owner+"/"+hdr.Name, data)
}

// ---- commits ----

type commitRow struct {
	ID      string
	B5      []byte
	Author  string
	Created string
	Labels  []string
	SCM     string
}

type commitsData struct {
	Header   moduleHeader
	Commits  []commitRow
	NextPage string
}

func (h *Handler) commitsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m, hdr, err := h.loadModule(r, "commits")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	commits, next, err := h.reg.ListCommits(ctx, registry.ListCommitsInput{
		Resource: registry.ResourceRefInput{ID: m.ID},
		Page:     storage.Page{Size: commitsPageSize, Token: r.URL.Query().Get("page")},
		Desc:     true,
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	labels, err := h.allLabels(ctx, m.ID, registry.LabelArchiveFilterUnarchivedOnly)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	byCommit := map[string][]string{}
	for _, l := range labels {
		byCommit[l.CommitID] = append(byCommit[l.CommitID], l.Name)
	}
	users := usernames{h: h}
	data := commitsData{Header: hdr, NextPage: next}
	for _, c := range commits {
		author, err := users.name(ctx, c.CreatedByUserID)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		data.Commits = append(data.Commits, commitRow{
			ID: c.ID, B5: c.B5Digest, Author: author, Created: fmtTime(c.CreateTime),
			Labels: byCommit[c.ID], SCM: c.SourceControlURL,
		})
	}
	h.render(w, r, http.StatusOK, "commits", hdr.Owner+"/"+hdr.Name+" · commits", data)
}

// allLabels pages through all labels of a module.
func (h *Handler) allLabels(ctx context.Context, moduleID string, filter registry.LabelArchiveFilter) ([]storage.Label, error) {
	var out []storage.Label
	page := storage.Page{Size: 250}
	for len(out) < maxListed {
		labels, next, err := h.reg.ListLabels(ctx, registry.ListLabelsInput{
			Resource: registry.ResourceRefInput{ID: moduleID}, Page: page, ArchiveFilter: filter,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, labels...)
		if next == "" {
			break
		}
		page.Token = next
	}
	return out, nil
}

// usernames resolves and caches commit/label authors for one request.
type usernames struct {
	h     *Handler
	names map[string]string
}

func (u *usernames) name(ctx context.Context, userID string) (string, error) {
	if userID == "" {
		return "", nil
	}
	if n, ok := u.names[userID]; ok {
		return n, nil
	}
	user, err := u.h.meta.GetUserByID(ctx, userID)
	if errors.Is(err, storage.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if u.names == nil {
		u.names = map[string]string{}
	}
	u.names[userID] = user.Username
	return user.Username, nil
}

// ---- labels ----

type labelRow struct {
	Name     string
	CommitID string
	Updated  string
	Archived bool
	Default  bool
}

type labelsData struct {
	Header moduleHeader
	Labels []labelRow
}

func (h *Handler) labelsPage(w http.ResponseWriter, r *http.Request) {
	m, hdr, err := h.loadModule(r, "labels")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	labels, err := h.allLabels(r.Context(), m.ID, registry.LabelArchiveFilterAll)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	data := labelsData{Header: hdr}
	for _, l := range labels {
		data.Labels = append(data.Labels, labelRow{
			Name: l.Name, CommitID: l.CommitID, Updated: fmtTime(l.UpdateTime),
			Archived: l.ArchiveTime != nil, Default: l.Name == m.DefaultLabelName,
		})
	}
	h.render(w, r, http.StatusOK, "labels", hdr.Owner+"/"+hdr.Name+" · labels", data)
}

type historyRow struct {
	CommitID string
	B5       []byte
	Author   string
	Moved    string
}

type labelHistoryData struct {
	Header   moduleHeader
	Label    string
	History  []historyRow
	NextPage string
}

func (h *Handler) labelHistoryPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, hdr, err := h.loadModule(r, "labels")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	label := r.PathValue("label")
	values, next, err := h.reg.ListLabelHistory(ctx, registry.ListLabelHistoryInput{
		Label: registry.ModuleLabelRefInput{Owner: hdr.Owner, Module: hdr.Name, Label: label},
		Page:  storage.Page{Size: commitsPageSize, Token: r.URL.Query().Get("page")},
		Desc:  true,
	})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	users := usernames{h: h}
	data := labelHistoryData{Header: hdr, Label: label, NextPage: next}
	for _, v := range values {
		author, err := users.name(ctx, v.Entry.UpdatedByUserID)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		data.History = append(data.History, historyRow{
			CommitID: v.Commit.ID, B5: v.Commit.B5Digest, Author: author, Moved: fmtTime(v.Entry.CreateTime),
		})
	}
	h.render(w, r, http.StatusOK, "label_history", hdr.Owner+"/"+hdr.Name+":"+label, data)
}

// ---- files ----

// treeNode is a directory or file of a commit's file tree.
type treeNode struct {
	Name     string
	Path     string
	Href     string
	Dir      bool
	Children []*treeNode
}

// buildTree builds the tree of files under dir ("" = root); files are sorted by
// path. Node links are base (".../files/<ref>") + "/" + escaped path.
func buildTree(files []storage.CommitFile, dir, base string) *treeNode {
	root := &treeNode{Name: dir, Path: dir, Dir: true, Href: base + "/" + escapeFilePath(dir)}
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	for _, f := range files {
		if !strings.HasPrefix(f.Path, prefix) {
			continue
		}
		node := root
		parts := strings.Split(strings.TrimPrefix(f.Path, prefix), "/")
		for i, part := range parts {
			last := i == len(parts)-1
			var child *treeNode
			for _, c := range node.Children {
				if c.Name == part && c.Dir == !last {
					child = c
					break
				}
			}
			if child == nil {
				p := prefix + strings.Join(parts[:i+1], "/")
				child = &treeNode{Name: part, Path: p, Href: base + "/" + escapeFilePath(p), Dir: !last}
				node.Children = append(node.Children, child)
			}
			node = child
		}
	}
	sortTree(root)
	return root
}

// sortTree orders directories before files, each by name.
func sortTree(n *treeNode) {
	slices.SortStableFunc(n.Children, func(a, b *treeNode) int {
		if a.Dir != b.Dir {
			if a.Dir {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	for _, c := range n.Children {
		sortTree(c)
	}
}

// filesBase is the file viewer URL prefix for ref.
func filesBase(owner, module, ref string) string {
	return "/" + url.PathEscape(owner) + "/" + url.PathEscape(module) + "/files/" + url.PathEscape(ref)
}

// crumb is one breadcrumb segment of a file path.
type crumb struct {
	Name string
	Path string
}

type sourceLine struct {
	Number int
	Text   string
}

type filesData struct {
	Header   moduleHeader
	CommitID string
	Path     string
	Crumbs   []crumb
	Tree     *treeNode // set for directory views
	Lines    []sourceLine
	IsFile   bool
	Size     int
}

func (h *Handler) filesPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, hdr, err := h.loadModule(r, "files")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	ref := registry.ResourceRefInput{Owner: hdr.Owner, Module: hdr.Name, Ref: hdr.Ref}
	c, err := h.reg.ResolveCommit(ctx, ref)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	filePath := r.PathValue("path")
	data := filesData{Header: hdr, CommitID: c.ID, Path: filePath}
	if filePath != "" {
		parts := strings.Split(filePath, "/")
		for i := range parts {
			data.Crumbs = append(data.Crumbs, crumb{Name: parts[i], Path: strings.Join(parts[:i+1], "/")})
		}
	}
	isFile := slices.ContainsFunc(c.Files, func(f storage.CommitFile) bool { return f.Path == filePath })
	switch {
	case isFile:
		contents, err := h.reg.Download(ctx, []registry.DownloadInput{{
			Resource: registry.ResourceRefInput{ID: c.ID}, Paths: []string{filePath},
		}})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		var content []byte
		for _, f := range contents[0].Files {
			if f.Path == filePath {
				content = f.Content
			}
		}
		if r.URL.Query().Get("raw") == "1" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", "inline")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(content)
			}
			return
		}
		data.IsFile = true
		data.Size = len(content)
		text := strings.TrimSuffix(string(content), "\n")
		if len(content) > 0 {
			for i, line := range strings.Split(text, "\n") {
				data.Lines = append(data.Lines, sourceLine{Number: i + 1, Text: line})
			}
		}
	default:
		tree := buildTree(c.Files, filePath, filesBase(hdr.Owner, hdr.Name, hdr.Ref))
		if (filePath != "" && len(tree.Children) == 0) || r.URL.Query().Get("raw") == "1" {
			h.renderError(w, r, http.StatusNotFound)
			return
		}
		data.Tree = tree
	}
	title := hdr.Owner + "/" + hdr.Name
	if filePath != "" {
		title += " · " + filePath
	}
	h.render(w, r, http.StatusOK, "files", title, data)
}

// ---- dependencies ----

type depsData struct {
	Header   moduleHeader
	CommitID string
	Graph    graphView
}

func (h *Handler) depsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, hdr, err := h.loadModule(r, "deps")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	g, err := h.reg.GetGraph(ctx, []registry.ResourceRefInput{{Owner: hdr.Owner, Module: hdr.Name, Ref: hdr.Ref}})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	nodes := make(map[graphNodeKey]graphNodeInfo, len(g.Commits)+len(g.ExternalCommits))
	owners := ownerNames{h: h}
	for _, c := range g.Commits {
		info, err := h.commitModule(ctx, &owners, c)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		nodes[makeGraphNodeKey("", c.ID)] = info
	}
	for _, ext := range g.ExternalCommits {
		nodes[makeGraphNodeKey(ext.Registry, ext.CommitID)] = graphNodeInfo{
			Registry: ext.Registry,
			Owner:    ext.OwnerName,
			Module:   ext.ModuleName,
			CommitID: ext.CommitID,
		}
	}
	root := g.Commits[0]
	data := depsData{Header: hdr, CommitID: root.ID, Graph: layoutGraph(root.ID, g.Commits, g.ExternalCommits, nodes, g.Edges)}
	h.render(w, r, http.StatusOK, "deps", hdr.Owner+"/"+hdr.Name+" · dependencies", data)
}

// commitModule names the module of a commit already authorized by the caller
// (GetGraph checks read access to every dependency module).
func (h *Handler) commitModule(ctx context.Context, owners *ownerNames, c storage.Commit) (graphNodeInfo, error) {
	m, err := h.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{ID: c.ModuleID})
	if err != nil {
		return graphNodeInfo{}, err
	}
	owner, err := owners.name(ctx, m.OwnerID)
	if err != nil {
		return graphNodeInfo{}, err
	}
	return graphNodeInfo{Owner: owner, Module: m.Name, CommitID: c.ID}, nil
}

// ---- API docs ----

// docEntry is a cached API doc of one commit (external links already resolved).
type docEntry struct {
	doc apidoc.Doc
}

type docsData struct {
	Header   moduleHeader
	CommitID string
	Doc      apidoc.Doc
}

func (h *Handler) docsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, hdr, err := h.loadModule(r, "docs")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	c, err := h.reg.ResolveCommit(ctx, registry.ResourceRefInput{Owner: hdr.Owner, Module: hdr.Name, Ref: hdr.Ref})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	entry, err := h.commitDoc(ctx, c)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.render(w, r, http.StatusOK, "docs", hdr.Owner+"/"+hdr.Name+" · docs", docsData{Header: hdr, CommitID: c.ID, Doc: entry.doc})
}

// commitDoc returns the cached API doc for commit c for the caller's principal,
// building and caching it on miss. Docs link to dependency modules the builder
// could read, so cache entries are keyed per principal.
func (h *Handler) commitDoc(ctx context.Context, c storage.Commit) (*docEntry, error) {
	cacheKey := c.ID + "|" + auth.FromContext(ctx).UserID
	if entry, ok := h.docs.Get(cacheKey); ok {
		return entry, nil
	}
	entry, err := h.buildDoc(ctx, c)
	if err != nil {
		return nil, err
	}
	h.docs.Add(cacheKey, entry)
	return entry, nil
}

// buildDoc compiles commit c (read access already checked) and documents its
// own .proto files, linking types from dependency modules to their docs.
func (h *Handler) buildDoc(ctx context.Context, c storage.Commit) (*docEntry, error) {
	fds, _, err := h.reg.GetFileDescriptorSet(ctx, registry.FDSResourceRef{ID: c.ID}, compiler.FDSOptions{IncludeSourceCodeInfo: true})
	if err != nil {
		return nil, fmt.Errorf("compile commit %s: %w", c.ID, err)
	}
	var moduleFiles []string
	for _, f := range c.Files {
		if f.Type == storage.FileTypeProto {
			moduleFiles = append(moduleFiles, f.Path)
		}
	}
	doc := apidoc.Build(fds, moduleFiles)
	if len(c.Deps) > 0 {
		g, err := h.reg.GetGraph(ctx, []registry.ResourceRefInput{{ID: c.ID}})
		if err != nil {
			return nil, err
		}
		owners := ownerNames{h: h}
		depDocs := map[string]string{} // file path => dep docs URL
		for _, dc := range g.Commits[1:] {
			info, err := h.commitModule(ctx, &owners, dc)
			if err != nil {
				return nil, err
			}
			base := "/" + info.Owner + "/" + info.Module + "/docs/" + dc.ID
			for _, f := range dc.Files {
				if f.Type == storage.FileTypeProto {
					depDocs[f.Path] = base
				}
			}
		}
		doc.LinkExternal(func(file, fullName string) string {
			base, ok := depDocs[file]
			if !ok {
				return ""
			}
			return base + "#" + fullName
		})
	}
	return &docEntry{doc: doc}, nil
}
