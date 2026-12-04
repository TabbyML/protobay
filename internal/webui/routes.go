package webui

import (
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/digest"
)

// routes registers the internal mux (Go 1.22 patterns). Owner names cannot
// contain "." and "static", "login", "logout", "settings", "new", and "search"
// are reserved owner names, so these never shadow Connect paths or each other.
func (h *Handler) routes() {
	h.mux.HandleFunc("GET /{$}", h.homePage)
	h.mux.HandleFunc("GET /search", h.searchPage)
	h.mux.HandleFunc("GET /login", h.loginPage)
	h.mux.HandleFunc("POST /login", h.loginSubmit)
	h.mux.HandleFunc("POST /logout", h.logoutSubmit)
	h.mux.HandleFunc("GET /login/oidc/start", h.oidcStart)
	h.mux.HandleFunc("GET /login/oidc/callback", h.oidcCallback)
	h.mux.HandleFunc("GET /settings/tokens", h.tokensPage)
	h.mux.HandleFunc("POST /settings/tokens", h.tokenCreateSubmit)
	h.mux.HandleFunc("POST /settings/tokens/revoke", h.tokenRevokeSubmit)
	h.mux.HandleFunc("GET /new", h.newPage)
	h.mux.HandleFunc("POST /new", h.newSubmit)
	h.mux.HandleFunc("GET /{owner}", h.ownerPage)
	h.mux.HandleFunc("GET /{org}/settings", h.orgSettingsPage)
	h.mux.HandleFunc("POST /{org}/settings", h.orgSettingsSubmit)
	h.mux.HandleFunc("POST /{org}/settings/members/add", h.orgMemberAddSubmit)
	h.mux.HandleFunc("POST /{org}/settings/members/role", h.orgMemberRoleSubmit)
	h.mux.HandleFunc("POST /{org}/settings/members/remove", h.orgMemberRemoveSubmit)
	h.mux.HandleFunc("GET /{owner}/{module}", h.modulePage)
	h.mux.HandleFunc("GET /{owner}/{module}/settings", h.moduleSettingsPage)
	h.mux.HandleFunc("POST /{owner}/{module}/settings", h.moduleSettingsSubmit)
	h.mux.HandleFunc("POST /{owner}/{module}/settings/delete", h.moduleDeleteSubmit)
	h.mux.HandleFunc("GET /{owner}/{module}/commits", h.commitsPage)
	h.mux.HandleFunc("GET /{owner}/{module}/commits/{commitID}/diff", h.commitDiffPage)
	h.mux.HandleFunc("GET /{owner}/{module}/compare", h.compareRedirect)
	h.mux.HandleFunc("GET /{owner}/{module}/compare/{spec}", h.comparePage)
	h.mux.HandleFunc("GET /{owner}/{module}/labels", h.labelsPage)
	h.mux.HandleFunc("GET /{owner}/{module}/labels/{label}", h.labelHistoryPage)
	h.mux.HandleFunc("GET /{owner}/{module}/files/{ref}", h.filesPage)
	h.mux.HandleFunc("GET /{owner}/{module}/files/{ref}/{path...}", h.filesPage)
	h.mux.HandleFunc("GET /{owner}/{module}/deps/{ref}", h.depsPage)
	h.mux.HandleFunc("GET /{owner}/{module}/docs/{ref}", h.docsPage)
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h.renderError(w, r, http.StatusNotFound)
	})
}

// serveOAuth2 dispatches /login/oauth2/<provider>/<action>. These routes are
// handled outside the ServeMux: their wildcard shape would otherwise conflict
// with the /{owner}/{module}/labels/{label} pattern.
func (h *Handler) serveOAuth2(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/login/oauth2/")
	provider, action, ok := strings.Cut(rest, "/")
	if !ok || provider == "" {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	switch action {
	case "start":
		h.oauth2Start(w, r, provider)
	case "callback":
		h.oauth2Callback(w, r, provider)
	default:
		h.renderError(w, r, http.StatusNotFound)
	}
}

func (h *Handler) serveStatic(w http.ResponseWriter, r *http.Request) {
	file := strings.TrimPrefix(r.URL.Path, "/static/")
	if file == "" || strings.Contains(file, "/") {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	a, ok := h.assets[file]
	if !ok {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", a.contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("ETag", `"`+a.version+`"`)
	if r.Header.Get("If-None-Match") == `"`+a.version+`"` {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method != http.MethodHead {
		_, _ = w.Write(a.content)
	}
}

// templateFuncs returns the helpers available to every template.
func (h *Handler) templateFuncs() template.FuncMap {
	return template.FuncMap{
		"asset": func(name string) string {
			a, ok := h.assets[name]
			if !ok {
				return "/static/" + url.PathEscape(name)
			}
			return "/static/" + url.PathEscape(name) + "?v=" + a.version
		},
		"seg":       url.PathEscape,
		"filePath":  escapeFilePath,
		"shortID":   shortID,
		"b5":        func(d []byte) string { return digest.String(digest.TypeB5, d) },
		"shortB5":   shortB5,
		"fmtTime":   fmtTime,
		"host":      func() string { return h.opts.PublicHost },
		"inc":       func(i int) int { return i + 1 },
		"hasPrefix": strings.HasPrefix,
	}
}

// escapeFilePath escapes each segment of a module file path, keeping "/".
func escapeFilePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// shortID abbreviates a commit ID to its last 12 hex digits: commit IDs are
// UUIDv7s whose leading digits are a timestamp shared by commits of one push.
func shortID(id string) string {
	if len(id) > 12 {
		return id[len(id)-12:]
	}
	return id
}

func shortB5(d []byte) string {
	s := hex.EncodeToString(d)
	if len(s) > 16 {
		s = s[:16]
	}
	return "b5:" + s + "…"
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
