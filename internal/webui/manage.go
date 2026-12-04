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
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
)

const (
	newPath                = "/new"
	maxDescriptionBytes    = 1000
	maxURLBytes            = 2000
	maxDefaultLabelBytes   = 128
	msgPublicRestricted    = "Creating or publishing public modules requires administrator privileges."
	msgDeleteConfirmFormat = "Type %q exactly to confirm deletion."
)

// isManageGetPath reports whether path is a GET-able self-service management
// page that enforces its own authentication redirect.
func isManageGetPath(path string) bool {
	if path == newPath {
		return true
	}
	if !strings.HasPrefix(path, "/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || auth.IsReservedOwnerName(parts[0]) {
		return false
	}
	switch len(parts) {
	case 2:
		// /{org}/settings
		return parts[1] == "settings"
	case 3:
		// /{owner}/{module}/settings
		return parts[1] != "" && parts[2] == "settings"
	}
	return false
}

// isManagePostPath reports whether path is one of the self-service management
// routes that accept POST submissions.
func isManagePostPath(path string) bool {
	if isManageGetPath(path) {
		return true
	}
	if !strings.HasPrefix(path, "/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) != 4 || parts[0] == "" || auth.IsReservedOwnerName(parts[0]) {
		return false
	}
	// /{owner}/{module}/settings/delete
	if parts[1] != "" && parts[2] == "settings" && parts[3] == "delete" {
		return true
	}
	// /{org}/settings/members/{add|role|remove}
	if parts[1] == "settings" && parts[2] == "members" &&
		(parts[3] == "add" || parts[3] == "role" || parts[3] == "remove") {
		return true
	}
	return false
}

// ---- /new: create module or organization ----

type newPageData struct {
	CSRFToken        string
	WritableOwners   []string
	PublicRestricted bool

	// Module form state
	ModuleOwner       string
	ModuleName        string
	ModuleDescription string
	ModuleVisibility  string // "private" or "public"
	ModuleError       string

	// Organization form state
	OrgName        string
	OrgDescription string
	OrgError       string
}

func (h *Handler) newPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := auth.FromContext(r.Context())
	if !p.Authenticated() {
		h.redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()))
		return
	}
	data := newPageData{
		ModuleOwner:      strings.TrimSpace(r.URL.Query().Get("owner")),
		ModuleVisibility: "private",
	}
	h.renderNew(w, r, http.StatusOK, data)
}

func (h *Handler) renderNew(w http.ResponseWriter, r *http.Request, status int, data newPageData) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	p := auth.FromContext(ctx)
	v := viewerFrom(ctx)
	owners, err := h.writableOwners(ctx, p)
	if err != nil {
		h.logger.ErrorContext(ctx, "webui list writable owners failed", "user_id", p.UserID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	data.CSRFToken = h.sessions.newCSRFToken(v.session)
	data.WritableOwners = owners
	data.PublicRestricted = h.reg.RestrictPublicToAdmins() && !p.Admin
	if data.ModuleOwner == "" || !slices.Contains(owners, data.ModuleOwner) {
		data.ModuleOwner = p.Username
	}
	if data.ModuleVisibility != "public" || data.PublicRestricted {
		data.ModuleVisibility = "private"
	}
	h.render(w, r, status, "new", "New module or organization", data)
}

// writableOwners returns the signed-in user's own name followed by every
// organization under which p may create a module (excludes viewer-only orgs),
// sorted by name.
func (h *Handler) writableOwners(ctx context.Context, p auth.Principal) ([]string, error) {
	return h.orgOwnersForPrincipal(ctx, p, true)
}

// accessibleOwners returns the signed-in user's own name followed by every
// organization p belongs to (or all organizations for admins), sorted by name.
func (h *Handler) accessibleOwners(ctx context.Context, p auth.Principal) ([]string, error) {
	return h.orgOwnersForPrincipal(ctx, p, false)
}

func (h *Handler) orgOwnersForPrincipal(ctx context.Context, p auth.Principal, writableOnly bool) ([]string, error) {
	var orgNames []string
	if p.Admin {
		var orgs []storage.Owner
		in := registry.ListOrganizationsInput{Page: storage.Page{Size: 250}}
		for len(orgs) < maxListed {
			batch, next, err := h.reg.ListOrganizations(ctx, in)
			if err != nil {
				return nil, err
			}
			orgs = append(orgs, batch...)
			if next == "" {
				break
			}
			in.Page.Token = next
		}
		orgNames = make([]string, 0, len(orgs))
		for _, o := range orgs {
			orgNames = append(orgNames, o.Name)
		}
	} else {
		memberships, err := h.meta.ListUserOrgMemberships(ctx, p.UserID)
		if err != nil {
			return nil, err
		}
		orgNames = make([]string, 0, len(memberships))
		for _, mem := range memberships {
			if len(orgNames) >= maxListed {
				break
			}
			org, err := h.meta.GetOwnerByID(ctx, mem.OrgID)
			if err != nil {
				if errors.Is(err, storage.ErrNotFound) {
					continue
				}
				return nil, err
			}
			if writableOnly && auth.CanCreateModuleUnder(p, org, mem.Role) != nil {
				continue
			}
			orgNames = append(orgNames, org.Name)
		}
	}
	slices.Sort(orgNames)
	out := make([]string, 0, 1+len(orgNames))
	out = append(out, p.Username)
	out = append(out, orgNames...)
	return out, nil
}

func (h *Handler) newSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if crossSite(r) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}
	ctx := r.Context()
	p := auth.FromContext(ctx)
	v := viewerFrom(ctx)
	if !p.Authenticated() || v.Username == "" {
		h.redirect(w, r, "/login?next="+url.QueryEscape(newPath))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest)
		return
	}
	if !h.sessions.validMAC(purposeNewCSRF, v.session.Nonce, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}

	switch r.PostForm.Get("kind") {
	case "module":
		h.handleCreateModule(w, r, p)
	case "org":
		h.handleCreateOrg(w, r, p)
	default:
		h.renderError(w, r, http.StatusBadRequest)
	}
}

func (h *Handler) handleCreateModule(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	ctx := r.Context()
	owner := strings.TrimSpace(r.PostForm.Get("owner"))
	name := strings.TrimSpace(r.PostForm.Get("name"))
	desc := strings.TrimSpace(r.PostForm.Get("description"))
	visRaw := strings.TrimSpace(r.PostForm.Get("visibility"))
	if visRaw == "" {
		visRaw = "private"
	}

	data := newPageData{
		ModuleOwner:       owner,
		ModuleName:        name,
		ModuleDescription: desc,
		ModuleVisibility:  visRaw,
	}

	if owner == "" {
		data.ModuleError = "Select an owner."
		h.renderNew(w, r, http.StatusBadRequest, data)
		return
	}
	if name == "" {
		data.ModuleError = "Module name is required."
		h.renderNew(w, r, http.StatusBadRequest, data)
		return
	}
	if len(desc) > maxDescriptionBytes {
		data.ModuleError = fmt.Sprintf("Description must be %d characters or fewer.", maxDescriptionBytes)
		h.renderNew(w, r, http.StatusBadRequest, data)
		return
	}
	vis, ok := parseVisibility(visRaw)
	if !ok {
		data.ModuleError = "Visibility must be private or public."
		h.renderNew(w, r, http.StatusBadRequest, data)
		return
	}
	if h.reg.RestrictPublicToAdmins() && !p.Admin && vis == storage.VisibilityPublic {
		data.ModuleError = msgPublicRestricted
		h.renderNew(w, r, http.StatusForbidden, data)
		return
	}

	mods, err := h.reg.CreateModules(ctx, []registry.CreateModuleInput{{
		Owner:       registry.OwnerRefInput{Name: owner},
		Name:        name,
		Visibility:  vis,
		Description: desc,
	}})
	if err != nil {
		status, msg := mapManageError(err, "module")
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(ctx, "webui create module failed", "user_id", p.UserID, "owner", owner, "name", name, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		data.ModuleError = msg
		h.renderNew(w, r, status, data)
		return
	}
	h.logger.InfoContext(ctx, "webui module created", "user_id", p.UserID, "owner", owner, "module", mods[0].Name)
	h.redirect(w, r, "/"+url.PathEscape(owner)+"/"+url.PathEscape(mods[0].Name))
}

func (h *Handler) handleCreateOrg(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	ctx := r.Context()
	name := strings.TrimSpace(r.PostForm.Get("name"))
	desc := strings.TrimSpace(r.PostForm.Get("description"))

	data := newPageData{
		OrgName:        name,
		OrgDescription: desc,
	}

	if name == "" {
		data.OrgError = "Organization name is required."
		h.renderNew(w, r, http.StatusBadRequest, data)
		return
	}
	if len(desc) > maxDescriptionBytes {
		data.OrgError = fmt.Sprintf("Description must be %d characters or fewer.", maxDescriptionBytes)
		h.renderNew(w, r, http.StatusBadRequest, data)
		return
	}

	orgs, err := h.reg.CreateOrganizations(ctx, []registry.CreateOrganizationInput{{
		Name:        name,
		Description: desc,
	}})
	if err != nil {
		status, msg := mapManageError(err, "organization")
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(ctx, "webui create org failed", "user_id", p.UserID, "name", name, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		data.OrgError = msg
		h.renderNew(w, r, status, data)
		return
	}
	h.logger.InfoContext(ctx, "webui org created", "user_id", p.UserID, "org", orgs[0].Name)
	h.redirect(w, r, "/"+url.PathEscape(orgs[0].Name))
}

// ---- /{owner}/{module}/settings ----

type moduleSettingsData struct {
	Header           moduleHeader
	CSRFToken        string
	Description      string
	URL              string
	Visibility       string
	DefaultLabel     string
	PublicRestricted bool
	Saved            bool
	Error            string
	DeleteError      string
}

func moduleSettingsPath(owner, module string) string {
	return "/" + url.PathEscape(owner) + "/" + url.PathEscape(module) + "/settings"
}

// resolveWritableModule resolves {owner}/{module} and enforces write access,
// rendering the appropriate error page (404 / 403 / 500) on failure.
func (h *Handler) resolveWritableModule(w http.ResponseWriter, r *http.Request) (storage.Module, moduleHeader, bool) {
	ctx := r.Context()
	m, err := h.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{
		Owner:  r.PathValue("owner"),
		Module: r.PathValue("module"),
	})
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) || errors.Is(err, registry.ErrInvalidArgument) {
			h.renderError(w, r, http.StatusNotFound)
			return storage.Module{}, moduleHeader{}, false
		}
		h.logger.ErrorContext(ctx, "webui resolve module for settings failed", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return storage.Module{}, moduleHeader{}, false
	}
	if err := h.reg.CheckModuleWrite(ctx, m); err != nil {
		if errors.Is(err, registry.ErrPermissionDenied) || errors.Is(err, registry.ErrUnauthenticated) {
			h.renderPermissionDenied(w, r)
			return storage.Module{}, moduleHeader{}, false
		}
		h.logger.ErrorContext(ctx, "webui check module write failed", "module_id", m.ID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return storage.Module{}, moduleHeader{}, false
	}
	owner, err := h.reg.ResolveOwnerRef(ctx, registry.OwnerRefInput{ID: m.OwnerID})
	if err != nil {
		h.logger.ErrorContext(ctx, "webui resolve module owner failed", "module_id", m.ID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return storage.Module{}, moduleHeader{}, false
	}
	hdr := moduleHeader{
		Owner:        owner.Name,
		Name:         m.Name,
		Description:  m.Description,
		URL:          m.URL,
		Private:      m.Visibility != storage.VisibilityPublic,
		Deprecated:   m.State == storage.ModuleStateDeprecated,
		DefaultLabel: m.DefaultLabelName,
		Tab:          "settings",
		Ref:          m.DefaultLabelName,
		CanWrite:     true,
	}
	return m, hdr, true
}

func (h *Handler) moduleSettingsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := auth.FromContext(r.Context())
	if !p.Authenticated() {
		h.redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()))
		return
	}
	m, hdr, ok := h.resolveWritableModule(w, r)
	if !ok {
		return
	}
	h.renderModuleSettings(w, r, http.StatusOK, m, hdr, moduleSettingsData{
		Description:  m.Description,
		URL:          m.URL,
		Visibility:   formatVisibility(m.Visibility),
		DefaultLabel: m.DefaultLabelName,
		Saved:        r.URL.Query().Get("saved") == "1",
	})
}

func (h *Handler) renderModuleSettings(w http.ResponseWriter, r *http.Request, status int, m storage.Module, hdr moduleHeader, data moduleSettingsData) {
	w.Header().Set("Cache-Control", "no-store")
	p := auth.FromContext(r.Context())
	v := viewerFrom(r.Context())
	data.Header = hdr
	data.CSRFToken = h.sessions.moduleSettingsCSRFToken(v.session, m.ID)
	data.PublicRestricted = h.reg.RestrictPublicToAdmins() && !p.Admin
	h.render(w, r, status, "module_settings", hdr.Owner+"/"+hdr.Name+" · settings", data)
}

func (h *Handler) moduleSettingsSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if crossSite(r) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}
	ctx := r.Context()
	p := auth.FromContext(ctx)
	v := viewerFrom(ctx)
	next := moduleSettingsPath(r.PathValue("owner"), r.PathValue("module"))
	if !p.Authenticated() || v.Username == "" {
		h.redirect(w, r, "/login?next="+url.QueryEscape(next))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest)
		return
	}
	m, hdr, ok := h.resolveWritableModule(w, r)
	if !ok {
		return
	}
	if !h.sessions.validMAC(purposeModuleSettingsCSRF, v.session.Nonce+"|"+m.ID, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}

	desc := strings.TrimSpace(r.PostForm.Get("description"))
	modURL := strings.TrimSpace(r.PostForm.Get("url"))
	visRaw := strings.TrimSpace(r.PostForm.Get("visibility"))
	defaultLabel := strings.TrimSpace(r.PostForm.Get("default_label"))

	data := moduleSettingsData{
		Description:  desc,
		URL:          modURL,
		Visibility:   visRaw,
		DefaultLabel: defaultLabel,
	}

	if len(desc) > maxDescriptionBytes {
		data.Error = fmt.Sprintf("Description must be %d characters or fewer.", maxDescriptionBytes)
		h.renderModuleSettings(w, r, http.StatusBadRequest, m, hdr, data)
		return
	}
	if len(modURL) > maxURLBytes {
		data.Error = fmt.Sprintf("URL must be %d characters or fewer.", maxURLBytes)
		h.renderModuleSettings(w, r, http.StatusBadRequest, m, hdr, data)
		return
	}
	if defaultLabel == "" || len(defaultLabel) > maxDefaultLabelBytes {
		data.Error = "Default label must not be empty."
		h.renderModuleSettings(w, r, http.StatusBadRequest, m, hdr, data)
		return
	}
	vis, validVis := parseVisibility(visRaw)
	if !validVis {
		data.Error = "Visibility must be private or public."
		h.renderModuleSettings(w, r, http.StatusBadRequest, m, hdr, data)
		return
	}

	in := registry.UpdateModuleInput{
		Module:           registry.ModuleRefInput{ID: m.ID},
		Description:      &desc,
		URL:              &modURL,
		DefaultLabelName: &defaultLabel,
	}
	if vis != m.Visibility {
		if h.reg.RestrictPublicToAdmins() && !p.Admin && vis == storage.VisibilityPublic {
			data.Error = msgPublicRestricted
			h.renderModuleSettings(w, r, http.StatusForbidden, m, hdr, data)
			return
		}
		in.Visibility = &vis
	}

	if _, err := h.reg.UpdateModules(ctx, []registry.UpdateModuleInput{in}); err != nil {
		status, msg := mapManageError(err, "module")
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(ctx, "webui update module failed", "user_id", p.UserID, "module_id", m.ID, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		data.Error = msg
		h.renderModuleSettings(w, r, status, m, hdr, data)
		return
	}

	h.logger.InfoContext(ctx, "webui module updated", "user_id", p.UserID, "owner", hdr.Owner, "module", hdr.Name)
	h.redirect(w, r, moduleSettingsPath(hdr.Owner, hdr.Name)+"?saved=1")
}

func (h *Handler) moduleDeleteSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if crossSite(r) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}
	ctx := r.Context()
	p := auth.FromContext(ctx)
	v := viewerFrom(ctx)
	next := moduleSettingsPath(r.PathValue("owner"), r.PathValue("module"))
	if !p.Authenticated() || v.Username == "" {
		h.redirect(w, r, "/login?next="+url.QueryEscape(next))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest)
		return
	}
	m, hdr, ok := h.resolveWritableModule(w, r)
	if !ok {
		return
	}
	if !h.sessions.validMAC(purposeModuleSettingsCSRF, v.session.Nonce+"|"+m.ID, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}

	confirm := strings.TrimSpace(r.PostForm.Get("confirm_name"))
	if confirm != m.Name {
		h.renderModuleSettings(w, r, http.StatusBadRequest, m, hdr, moduleSettingsData{
			Description:  m.Description,
			URL:          m.URL,
			Visibility:   formatVisibility(m.Visibility),
			DefaultLabel: m.DefaultLabelName,
			DeleteError:  fmt.Sprintf(msgDeleteConfirmFormat, m.Name),
		})
		return
	}

	if err := h.reg.DeleteModules(ctx, []registry.ModuleRefInput{{ID: m.ID}}); err != nil {
		status, msg := mapManageError(err, "module")
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(ctx, "webui delete module failed", "user_id", p.UserID, "module_id", m.ID, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		h.renderModuleSettings(w, r, status, m, hdr, moduleSettingsData{
			Description:  m.Description,
			URL:          m.URL,
			Visibility:   formatVisibility(m.Visibility),
			DefaultLabel: m.DefaultLabelName,
			DeleteError:  msg,
		})
		return
	}

	h.logger.InfoContext(ctx, "webui module deleted", "user_id", p.UserID, "owner", hdr.Owner, "module", hdr.Name)
	h.redirect(w, r, "/"+url.PathEscape(hdr.Owner))
}

// ---- /{org}/settings ----

type orgSettingsData struct {
	Org         storage.Owner
	CSRFToken   string
	Description string
	Members     []memberRow
	AddUsername string
	AddRole     string
	Saved       string
	Error       string
	MemberError string
}

func orgSettingsPath(org string) string {
	return "/" + url.PathEscape(org) + "/settings"
}

// resolveManagedOrg resolves {org} as an organization and enforces CanManageOrg,
// rendering the appropriate error page (404 / 403 / 500) on failure.
func (h *Handler) resolveManagedOrg(w http.ResponseWriter, r *http.Request) (storage.Owner, bool) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	orgs, err := h.reg.GetOrganizations(ctx, []registry.OwnerRefInput{{Name: r.PathValue("org")}})
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) || errors.Is(err, registry.ErrInvalidArgument) {
			h.renderError(w, r, http.StatusNotFound)
			return storage.Owner{}, false
		}
		h.logger.ErrorContext(ctx, "webui resolve org for settings failed", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return storage.Owner{}, false
	}
	org := orgs[0]
	var role storage.OrgRole
	if !p.Admin {
		mem, err := h.meta.GetOrgMember(ctx, org.ID, p.UserID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			h.logger.ErrorContext(ctx, "webui lookup org role failed", "org_id", org.ID, "user_id", p.UserID, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return storage.Owner{}, false
		}
		if err == nil {
			role = mem.Role
		}
	}
	if err := auth.CanManageOrg(p, org.ID, role); err != nil {
		h.renderPermissionDenied(w, r)
		return storage.Owner{}, false
	}
	return org, true
}

func (h *Handler) orgSettingsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := auth.FromContext(r.Context())
	if !p.Authenticated() {
		h.redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()))
		return
	}
	org, ok := h.resolveManagedOrg(w, r)
	if !ok {
		return
	}
	var savedMsg string
	switch r.URL.Query().Get("saved") {
	case "description":
		savedMsg = "Organization description saved."
	case "member":
		savedMsg = "Organization members updated."
	}
	h.renderOrgSettings(w, r, http.StatusOK, org, orgSettingsData{
		Description: org.Description,
		AddRole:     "member",
		Saved:       savedMsg,
	})
}

func (h *Handler) renderOrgSettings(w http.ResponseWriter, r *http.Request, status int, org storage.Owner, data orgSettingsData) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	v := viewerFrom(ctx)
	members, err := h.reg.ListOrgMembers(ctx, registry.OwnerRefInput{ID: org.ID})
	if err != nil {
		h.logger.ErrorContext(ctx, "webui list org members failed", "org_id", org.ID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	rows := make([]memberRow, 0, len(members))
	for _, m := range members {
		rows = append(rows, memberRow{
			Username: m.Username,
			Role:     formatOrgRole(m.Role),
		})
	}
	data.Org = org
	data.CSRFToken = h.sessions.orgSettingsCSRFToken(v.session, org.ID)
	data.Members = rows
	if data.AddRole == "" {
		data.AddRole = "member"
	}
	h.render(w, r, status, "org_settings", org.Name+" · settings", data)
}

func (h *Handler) parseOrgSettingsPost(w http.ResponseWriter, r *http.Request) (auth.Principal, storage.Owner, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if crossSite(r) {
		h.renderError(w, r, http.StatusForbidden)
		return auth.Principal{}, storage.Owner{}, false
	}
	ctx := r.Context()
	p := auth.FromContext(ctx)
	v := viewerFrom(ctx)
	next := orgSettingsPath(r.PathValue("org"))
	if !p.Authenticated() || v.Username == "" {
		h.redirect(w, r, "/login?next="+url.QueryEscape(next))
		return auth.Principal{}, storage.Owner{}, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest)
		return auth.Principal{}, storage.Owner{}, false
	}
	org, ok := h.resolveManagedOrg(w, r)
	if !ok {
		return auth.Principal{}, storage.Owner{}, false
	}
	if !h.sessions.validMAC(purposeOrgSettingsCSRF, v.session.Nonce+"|"+org.ID, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, http.StatusForbidden)
		return auth.Principal{}, storage.Owner{}, false
	}
	return p, org, true
}

func (h *Handler) orgSettingsSubmit(w http.ResponseWriter, r *http.Request) {
	p, org, ok := h.parseOrgSettingsPost(w, r)
	if !ok {
		return
	}
	desc := strings.TrimSpace(r.PostForm.Get("description"))
	if len(desc) > maxDescriptionBytes {
		h.renderOrgSettings(w, r, http.StatusBadRequest, org, orgSettingsData{
			Description: desc,
			Error:       fmt.Sprintf("Description must be %d characters or fewer.", maxDescriptionBytes),
		})
		return
	}
	if _, err := h.reg.UpdateOrganizations(r.Context(), []registry.UpdateOrganizationInput{{
		Ref:         registry.OwnerRefInput{ID: org.ID},
		Description: &desc,
	}}); err != nil {
		status, msg := mapManageError(err, "organization")
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(r.Context(), "webui update org failed", "user_id", p.UserID, "org_id", org.ID, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		h.renderOrgSettings(w, r, status, org, orgSettingsData{
			Description: desc,
			Error:       msg,
		})
		return
	}
	h.logger.InfoContext(r.Context(), "webui org updated", "user_id", p.UserID, "org", org.Name)
	h.redirect(w, r, orgSettingsPath(org.Name)+"?saved=description")
}

func (h *Handler) orgMemberAddSubmit(w http.ResponseWriter, r *http.Request) {
	p, org, ok := h.parseOrgSettingsPost(w, r)
	if !ok {
		return
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	roleRaw := strings.TrimSpace(r.PostForm.Get("role"))
	if username == "" {
		h.renderOrgSettings(w, r, http.StatusBadRequest, org, orgSettingsData{
			Description: org.Description,
			AddUsername: username,
			AddRole:     roleRaw,
			MemberError: "Username is required.",
		})
		return
	}
	role, validRole := parseOrgRole(roleRaw)
	if !validRole {
		h.renderOrgSettings(w, r, http.StatusBadRequest, org, orgSettingsData{
			Description: org.Description,
			AddUsername: username,
			AddRole:     roleRaw,
			MemberError: "Role must be viewer, member, or owner.",
		})
		return
	}
	if _, err := h.reg.PutOrgMember(r.Context(), registry.OwnerRefInput{ID: org.ID}, username, role); err != nil {
		status, msg := mapMemberError(err, username)
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(r.Context(), "webui add org member failed", "user_id", p.UserID, "org_id", org.ID, "target", username, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		h.renderOrgSettings(w, r, status, org, orgSettingsData{
			Description: org.Description,
			AddUsername: username,
			AddRole:     roleRaw,
			MemberError: msg,
		})
		return
	}
	h.logger.InfoContext(r.Context(), "webui org member added", "user_id", p.UserID, "org", org.Name, "member", username, "role", roleRaw)
	h.redirect(w, r, orgSettingsPath(org.Name)+"?saved=member")
}

func (h *Handler) orgMemberRoleSubmit(w http.ResponseWriter, r *http.Request) {
	p, org, ok := h.parseOrgSettingsPost(w, r)
	if !ok {
		return
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	roleRaw := strings.TrimSpace(r.PostForm.Get("role"))
	if username == "" {
		h.renderOrgSettings(w, r, http.StatusBadRequest, org, orgSettingsData{
			Description: org.Description,
			MemberError: "Username is required.",
		})
		return
	}
	role, validRole := parseOrgRole(roleRaw)
	if !validRole {
		h.renderOrgSettings(w, r, http.StatusBadRequest, org, orgSettingsData{
			Description: org.Description,
			MemberError: "Role must be viewer, member, or owner.",
		})
		return
	}
	if _, err := h.reg.PutOrgMember(r.Context(), registry.OwnerRefInput{ID: org.ID}, username, role); err != nil {
		status, msg := mapMemberError(err, username)
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(r.Context(), "webui update org member role failed", "user_id", p.UserID, "org_id", org.ID, "target", username, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		h.renderOrgSettings(w, r, status, org, orgSettingsData{
			Description: org.Description,
			MemberError: msg,
		})
		return
	}
	h.logger.InfoContext(r.Context(), "webui org member role updated", "user_id", p.UserID, "org", org.Name, "member", username, "role", roleRaw)
	h.redirect(w, r, orgSettingsPath(org.Name)+"?saved=member")
}

func (h *Handler) orgMemberRemoveSubmit(w http.ResponseWriter, r *http.Request) {
	p, org, ok := h.parseOrgSettingsPost(w, r)
	if !ok {
		return
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	if username == "" {
		h.renderOrgSettings(w, r, http.StatusBadRequest, org, orgSettingsData{
			Description: org.Description,
			MemberError: "Username is required.",
		})
		return
	}
	if err := h.reg.RemoveOrgMember(r.Context(), registry.OwnerRefInput{ID: org.ID}, username); err != nil {
		status, msg := mapMemberError(err, username)
		if status == http.StatusInternalServerError {
			h.logger.ErrorContext(r.Context(), "webui remove org member failed", "user_id", p.UserID, "org_id", org.ID, "target", username, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		h.renderOrgSettings(w, r, status, org, orgSettingsData{
			Description: org.Description,
			MemberError: msg,
		})
		return
	}
	h.logger.InfoContext(r.Context(), "webui org member removed", "user_id", p.UserID, "org", org.Name, "member", username)
	h.redirect(w, r, orgSettingsPath(org.Name)+"?saved=member")
}

// ---- helpers ----

func parseVisibility(raw string) (storage.Visibility, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "private":
		return storage.VisibilityPrivate, true
	case "public":
		return storage.VisibilityPublic, true
	default:
		return 0, false
	}
}

func formatVisibility(v storage.Visibility) string {
	if v == storage.VisibilityPublic {
		return "public"
	}
	return "private"
}

func parseOrgRole(raw string) (storage.OrgRole, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "viewer":
		return storage.OrgRoleViewer, true
	case "member":
		return storage.OrgRoleMember, true
	case "owner":
		return storage.OrgRoleOwner, true
	default:
		return 0, false
	}
}

func formatOrgRole(r storage.OrgRole) string {
	switch r {
	case storage.OrgRoleOwner:
		return "owner"
	case storage.OrgRoleViewer:
		return "viewer"
	default:
		return "member"
	}
}

// mapManageError turns a registry mutation error into an HTTP status and
// human-readable form error message.
func mapManageError(err error, kind string) (int, string) {
	switch {
	case errors.Is(err, registry.ErrInvalidArgument):
		msg := strings.TrimPrefix(err.Error(), registry.ErrInvalidArgument.Error()+": ")
		return http.StatusBadRequest, msg
	case errors.Is(err, registry.ErrPermissionDenied):
		if strings.Contains(err.Error(), "admin privileges") {
			return http.StatusForbidden, msgPublicRestricted
		}
		return http.StatusForbidden, "You do not have permission to perform this action."
	case errors.Is(err, storage.ErrAlreadyExists):
		if kind == "organization" {
			return http.StatusConflict, "An owner with that name already exists."
		}
		return http.StatusConflict, "A module with that name already exists under this owner."
	case errors.Is(err, storage.ErrInUse):
		return http.StatusConflict, "This module cannot be deleted because another module depends on its commits."
	case errors.Is(err, storage.ErrNotFound):
		return http.StatusNotFound, "The requested resource was not found."
	case errors.Is(err, registry.ErrQuotaExceeded):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, registry.ErrRateLimited):
		return http.StatusTooManyRequests, "Too many requests. Please wait a moment and try again."
	default:
		return http.StatusInternalServerError, ""
	}
}

func mapMemberError(err error, username string) (int, string) {
	switch {
	case errors.Is(err, registry.ErrFailedPrecondition):
		return http.StatusConflict, "Cannot remove or demote the last owner of this organization."
	case errors.Is(err, storage.ErrNotFound):
		return http.StatusBadRequest, fmt.Sprintf("User %q was not found.", username)
	case errors.Is(err, registry.ErrInvalidArgument):
		msg := strings.TrimPrefix(err.Error(), registry.ErrInvalidArgument.Error()+": ")
		return http.StatusBadRequest, msg
	case errors.Is(err, registry.ErrPermissionDenied):
		return http.StatusForbidden, "You do not have permission to manage organization members."
	case errors.Is(err, registry.ErrRateLimited):
		return http.StatusTooManyRequests, "Too many requests. Please wait a moment and try again."
	default:
		return http.StatusInternalServerError, ""
	}
}
