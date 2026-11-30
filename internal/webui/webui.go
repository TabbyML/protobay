// Package webui serves the embedded, server-rendered registry browser: owner
// directory, module pages, file/source viewer, commits and labels, dependency
// graph and generated Protobuf API docs.
//
// Every request runs as the anonymous principal through registry.Service, so
// module visibility and auth.allow_anonymous_read are enforced by the registry.
// The handler is mounted on the server mux only at "/" and routes internally.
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
	"path"
	"strings"

	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

//go:embed templates/*.html static/*
var embedded embed.FS

// contentSecurityPolicy forbids inline scripts/styles and any third-party origin.
const contentSecurityPolicy = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// docCacheSize bounds the in-process API doc cache (entries keyed by commit id).
const docCacheSize = 128

// Options configures the Web UI.
type Options struct {
	Title      string // site title; "" = "pbsr"
	PublicHost string // registry host used in buf CLI snippets
	Logger     *slog.Logger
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
		opts.Title = "pbsr"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	h := &Handler{
		reg:    reg,
		meta:   meta,
		opts:   opts,
		logger: opts.Logger,
		mux:    http.NewServeMux(),
		docs:   newLRUCache[*docEntry](docCacheSize),
	}
	h.assets = loadAssets()
	h.pages = parsePages(h.templateFuncs())
	h.routes()
	return h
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

// ServeHTTP sets security headers, forces the anonymous principal and dispatches.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Content-Security-Policy", contentSecurityPolicy)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Referrer-Policy", "same-origin")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		hdr.Set("Allow", "GET, HEAD")
		h.renderError(w, r, http.StatusMethodNotAllowed)
		return
	}
	// Phase 2 UI is anonymous-only: never act on credentials a caller may send.
	ctx := auth.WithPrincipal(r.Context(), auth.Principal{})
	r = r.WithContext(ctx)
	if !strings.HasPrefix(r.URL.Path, "/static/") {
		if err := h.checkBrowsable(r); err != nil {
			if errors.Is(err, registry.ErrUnauthenticated) {
				h.renderError(w, r, http.StatusUnauthorized)
				return
			}
			h.fail(w, r, err)
			return
		}
	}
	h.mux.ServeHTTP(w, r)
}

// checkBrowsable returns registry.ErrUnauthenticated when anonymous reads are
// disabled. The registry's anonymous-read gate runs before any lookup, so a
// 401 here never depends on the requested resource.
func (h *Handler) checkBrowsable(r *http.Request) error {
	_, _, err := h.reg.ListOrganizations(r.Context(), registry.ListOrganizationsInput{Page: storage.Page{Size: 1}})
	return err
}

// errorPage is the data of error.html.
type errorPage struct {
	Status  int
	Heading string
	Message string
	Host    string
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
	p := errorPage{Status: status, Host: h.opts.PublicHost}
	switch status {
	case http.StatusUnauthorized:
		p.Heading = "Sign-in required"
		p.Message = "This registry does not allow anonymous browsing. Use the buf CLI or the API with an access token."
	case http.StatusNotFound:
		p.Heading = "Not found"
		p.Message = "The page you requested does not exist or is not public."
	case http.StatusMethodNotAllowed:
		p.Heading = "Method not allowed"
		p.Message = "The Web UI is read-only."
	default:
		p.Heading = "Something went wrong"
		p.Message = "An internal error occurred. It has been logged."
	}
	h.render(w, r, status, "error", p.Heading, p)
}

// layoutData is the root value passed to every page template.
type layoutData struct {
	Site      string
	PageTitle string
	Data      any
}

// render executes page into a buffer first so template errors never produce
// partial responses.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, page, title string, data any) {
	t, ok := h.pages[page]
	if !ok {
		panic(fmt.Sprintf("webui: unknown page template %q", page))
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", layoutData{Site: h.opts.Title, PageTitle: title, Data: data}); err != nil {
		h.logger.Error("webui render failed", "page", page, "error", err)
		if page != "error" {
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}
