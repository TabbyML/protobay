// Package webui serves the embedded, server-rendered registry browser: owner
// directory, module pages, file/source viewer, commits and labels, dependency
// graph and generated Protobuf API docs.
//
// Every request runs through registry.Service as the principal of its signed
// browser session cookie (see /login), or as the anonymous principal, so module
// visibility and auth.allow_anonymous_read are enforced by the registry.
// Authorization headers are ignored on these browser routes. The handler is
// mounted on the server mux only at "/" and routes internally.
package webui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/loginthrottle"
	"github.com/TabbyML/protobay/internal/oauth2"
	"github.com/TabbyML/protobay/internal/oidc"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
)

//go:embed templates/*.html static/*
var embedded embed.FS

// contentSecurityPolicy forbids inline scripts/styles and any third-party origin.
const contentSecurityPolicy = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// docCacheSize bounds the in-process API doc cache (entries keyed by commit id).
const docCacheSize = 128

// Options configures the Web UI.
type Options struct {
	Title      string // site title; "" = "protobay"
	PublicHost string // registry host used in buf CLI snippets
	// Notice is optional free text shown as a banner at the top of every page
	// when non-empty; "" shows no banner.
	Notice string
	// FooterNote is optional free text appended to the footer sentence when
	// non-empty; "" appends nothing.
	FooterNote string
	Logger *slog.Logger
	// Authenticator verifies API tokens pasted into the sign-in form; nil
	// disables token sign-in (password sign-in stays available).
	Authenticator *auth.Authenticator
	// SessionTTL is the browser session lifetime; 0 = 12h.
	SessionTTL time.Duration
	// SessionSecret keys session and CSRF HMACs; empty = random per process.
	SessionSecret []byte
	// SecureCookies sets the Secure cookie attribute (the server terminates
	// TLS). It is also set for requests that arrive over TLS.
	SecureCookies bool
	// Throttle is the shared failed-login throttle. nil creates a default one;
	// wire the same instance into the device-flow handler so a lockout spans
	// both sign-in surfaces.
	Throttle *loginthrottle.Throttle
	// OIDC enables "Sign in with SSO" on /login when Issuer is set, reusing
	// the device-flow OIDC provider configuration.
	OIDC config.OIDCConfig
	// T030: OAuth2 enables "Sign in with <name>" buttons on /login for each
	// configured generic OAuth2 provider (GitHub preset, GitLab, Gitea, ...).
	OAuth2 []config.OAuth2Provider
	// T045: DisablePasswordLogin hides and rejects username/password sign-in
	// on /login, showing only configured OIDC/OAuth2 providers.
	DisablePasswordLogin bool
}

// Handler serves the Web UI.
type Handler struct {
	reg    *registry.Service
	meta   storage.MetadataStore
	opts   Options
	logger *slog.Logger
	mux    *http.ServeMux
	pages  map[string]*template.Template
	assets map[string]staticAsset
	docs   *lruCache[*docEntry]

	sessions        *sessionManager
	signInFailDelay time.Duration
	throttle        *loginthrottle.Throttle
	oidcClient      *oidc.Client
	// oauth2Clients maps a provider id to its client (T030).
	oauth2Clients map[string]*oauth2.Client
}

// staticAsset is an embedded static file with its content-hash version.
type staticAsset struct {
	content     []byte
	contentType string
	version     string
}

// New returns the Web UI handler. Mount it on the server mux at "/" only.
func New(reg *registry.Service, meta storage.MetadataStore, opts Options) *Handler {
	if opts.Title == "" {
		opts.Title = "protobay"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Throttle == nil {
		opts.Throttle = loginthrottle.New(loginthrottle.Config{})
	}
	h := &Handler{
		reg:    reg,
		meta:   meta,
		opts:   opts,
		logger: opts.Logger,
		mux:    http.NewServeMux(),
		docs:   newLRUCache[*docEntry](docCacheSize),

		sessions:        newSessionManagerWithStore(opts.SessionSecret, opts.SessionTTL, meta),
		signInFailDelay: defaultSignInFailDelay,
		throttle:        opts.Throttle,
	}
	h.assets = loadAssets()
	h.pages = parsePages(h.templateFuncs())
	if opts.OIDC.Issuer != "" {
		h.oidcClient = oidc.New(opts.OIDC, h.oidcRedirectURL(), time.Now)
	}
	if len(opts.OAuth2) > 0 {
		h.oauth2Clients = make(map[string]*oauth2.Client, len(opts.OAuth2))
		for _, p := range opts.OAuth2 {
			h.oauth2Clients[p.ID] = oauth2.New(p, h.oauth2RedirectURL(p.ID))
		}
	}
	h.routes()
	return h
}

// oidcRedirectURL is the callback registered with the provider for Web UI
// sign-in. Unlike the device flow there is no config override; it is derived
// from server.public_host.
func (h *Handler) oidcRedirectURL() string {
	return oidc.PublicBaseURL(h.opts.PublicHost) + "/login/oidc/callback"
}

// oauth2RedirectURL is the callback registered with a generic OAuth2 provider.
func (h *Handler) oauth2RedirectURL(providerID string) string {
	return oidc.PublicBaseURL(h.opts.PublicHost) + "/login/oauth2/" + url.PathEscape(providerID) + "/callback"
}

func loadAssets() map[string]staticAsset {
	entries, err := fs.ReadDir(embedded, "static")
	if err != nil {
		panic(fmt.Sprintf("webui: read embedded static dir: %v", err))
	}
	out := make(map[string]staticAsset, len(entries))
	for _, e := range entries {
		b, err := embedded.ReadFile("static/" + e.Name())
		if err != nil {
			panic(fmt.Sprintf("webui: read embedded %s: %v", e.Name(), err))
		}
		sum := sha256.Sum256(b)
		ct := "application/octet-stream"
		switch path.Ext(e.Name()) {
		case ".css":
			ct = "text/css; charset=utf-8"
		case ".js":
			ct = "text/javascript; charset=utf-8"
		case ".svg":
			ct = "image/svg+xml"
		}
		out[e.Name()] = staticAsset{content: b, contentType: ct, version: hex.EncodeToString(sum[:])[:12]}
	}
	return out
}

// parsePages parses each page template together with the shared layout and partials.
func parsePages(funcs template.FuncMap) map[string]*template.Template {
	names, err := fs.Glob(embedded, "templates/*.html")
	if err != nil {
		panic(fmt.Sprintf("webui: glob templates: %v", err))
	}
	pages := map[string]*template.Template{}
	for _, n := range names {
		base := path.Base(n)
		if base == "layout.html" || base == "partials.html" {
			continue
		}
		t := template.Must(template.New(base).Funcs(funcs).ParseFS(embedded,
			"templates/layout.html", "templates/partials.html", n))
		pages[strings.TrimSuffix(base, ".html")] = t
	}
	return pages
}

// ServeHTTP sets security headers, resolves the principal from the session
// cookie (never from Authorization headers) and dispatches.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Content-Security-Policy", contentSecurityPolicy)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Referrer-Policy", "same-origin")
	loginPath := r.URL.Path == "/login" || r.URL.Path == "/logout"
	tokenPath := r.URL.Path == "/settings/tokens" || r.URL.Path == "/settings/tokens/revoke"
	managePostPath := isManagePostPath(r.URL.Path)
	manageAuthSelf := isManageGetPath(r.URL.Path) || (r.Method == http.MethodPost && managePostPath)
	postAllowed := loginPath || tokenPath || managePostPath
	oidcPath := strings.HasPrefix(r.URL.Path, "/login/oidc/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead && (r.Method != http.MethodPost || !postAllowed) {
		if postAllowed {
			hdr.Set("Allow", "GET, HEAD, POST")
		} else {
			hdr.Set("Allow", "GET, HEAD")
		}
		h.renderError(w, r, http.StatusMethodNotAllowed)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/static/") {
		h.serveStatic(w, r)
		return
	}
	// /login/oauth2/<provider>/<action> is dispatched here, not on the mux:
	// its wildcard shape would conflict with /{owner}/{module}/labels/{label}.
	if strings.HasPrefix(r.URL.Path, "/login/oauth2/") {
		h.serveOAuth2(w, r)
		return
	}
	hdr.Add("Vary", "Cookie")
	p, v, clear, err := h.sessionPrincipal(r)
	if err != nil {
		h.logger.Error("webui session lookup failed", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	if clear {
		h.clearCookie(w, r, sessionCookieName)
	}
	if p.Authenticated() {
		// Pages of signed-in users may show private modules: never cache them.
		hdr.Set("Cache-Control", "no-store")
	}
	r = r.WithContext(withViewer(auth.WithPrincipal(r.Context(), p), v))
	if !loginPath && !oidcPath && !tokenPath && !manageAuthSelf {
		if err := h.checkBrowsable(r); err != nil {
			if errors.Is(err, registry.ErrUnauthenticated) {
				h.redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()))
				return
			}
			h.fail(w, r, err)
			return
		}
	}
	h.mux.ServeHTTP(w, r)
}

// checkBrowsable returns registry.ErrUnauthenticated for anonymous requests
// when anonymous reads are disabled. The registry's anonymous-read gate runs
// before any lookup, so the sign-in redirect never depends on the resource.
func (h *Handler) checkBrowsable(r *http.Request) error {
	_, _, err := h.reg.ListOrganizations(r.Context(), registry.ListOrganizationsInput{Page: storage.Page{Size: 1}})
	return err
}

// errorPage is the data of error.html.
type errorPage struct {
	Status  int
	Heading string
	Message string
}

// fail renders the error page matching err. Called after checkBrowsable, so an
// authorization error means the resource is private: it renders as 404 to avoid
// disclosing that it exists.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, storage.ErrNotFound),
		errors.Is(err, registry.ErrUnauthenticated),
		errors.Is(err, registry.ErrPermissionDenied),
		errors.Is(err, registry.ErrInvalidArgument):
		h.renderError(w, r, http.StatusNotFound)
	default:
		h.logger.Error("webui request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
	}
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, status int) {
	p := errorPage{Status: status}
	switch status {
	case http.StatusBadRequest:
		p.Heading = "Bad request"
		p.Message = "The request could not be read."
	case http.StatusForbidden:
		p.Heading = "Request rejected"
		p.Message = "The request could not be verified as coming from this site. Reload the page and try again."
	case http.StatusNotFound:
		p.Heading = "Not found"
		p.Message = "The page you requested does not exist or you do not have access to it."
	case http.StatusMethodNotAllowed:
		p.Heading = "Method not allowed"
		p.Message = "This HTTP method is not allowed for this page."
	default:
		p.Heading = "Something went wrong"
		p.Message = "An internal error occurred. It has been logged."
	}
	h.render(w, r, status, "error", p.Heading, p)
}

func (h *Handler) renderPermissionDenied(w http.ResponseWriter, r *http.Request) {
	p := errorPage{
		Status:  http.StatusForbidden,
		Heading: "Access denied",
		Message: "You do not have permission to perform this action.",
	}
	h.render(w, r, http.StatusForbidden, "error", p.Heading, p)
}

// layoutData is the root value passed to every page template.
type layoutData struct {
	Site      string
	PageTitle string
	// Notice is the optional site notice banner text; "" hides the banner.
	Notice string
	// FooterNote is optional free text appended to the footer sentence; ""
	// appends nothing.
	FooterNote string
	// Viewer is the signed-in user shown in the nav bar. Error pages always
	// get the zero (anonymous) viewer so their bodies never depend on who
	// asked: a private module's 404 is byte-identical for everyone.
	Viewer      viewer
	SearchQuery string
	Data        any
}

// render executes page into a buffer first so template errors never produce
// partial responses.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, page, title string, data any) {
	t, ok := h.pages[page]
	if !ok {
		panic(fmt.Sprintf("webui: unknown page template %q", page))
	}
	ld := layoutData{Site: h.opts.Title, Notice: h.opts.Notice, FooterNote: h.opts.FooterNote, PageTitle: title, Data: data}
	if page != "error" {
		ld.Viewer = viewerFrom(r.Context())
		if sd, ok := data.(searchData); ok {
			ld.SearchQuery = sd.Query
		}
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", ld); err != nil {
		h.logger.Error("webui render failed", "page", page, "error", err)
		if page != "error" {
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if page == "login" || page == "tokens" || page == "new" || page == "module_settings" || page == "org_settings" {
		w.Header().Set("Cache-Control", "no-store")
	} else if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}
