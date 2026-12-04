package webui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
)

const (
	// searchModuleDisplayCap bounds the number of matching modules rendered.
	searchModuleDisplayCap = 50
	// searchSymbolModuleCap bounds the number of readable modules whose
	// default-label latest commit is inspected for Protobuf symbols.
	searchSymbolModuleCap = 50
	// searchSymbolListPages bounds the number of ListModules pages scanned
	// while collecting readable modules for symbol discovery.
	searchSymbolListPages = 4
	// searchSymbolResultCap bounds the number of matching Protobuf symbols rendered.
	searchSymbolResultCap = 100
	// searchCommentSnippetRunes caps symbol comment previews in search results.
	searchCommentSnippetRunes = 160
)

type symbolRow struct {
	Kind     string // "package", "service", "rpc", "message", "enum"
	Name     string
	FullName string
	Owner    string
	Module   string
	Private  bool
	Href     string // /{owner}/{module}/docs/{default_label}#{anchor}
	Comment  string
}

type searchData struct {
	Query            string
	Modules          []moduleRow
	ModulesTruncated bool
	Symbols          []symbolRow
	SymbolsTruncated bool
}

func (h *Handler) searchPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if query == "" {
		h.render(w, r, http.StatusOK, "search", "Search", searchData{})
		return
	}

	p := auth.FromContext(ctx)
	allowAnon := h.reg.AllowAnonymousRead()
	roles, err := h.principalOrgRoles(ctx, p)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	rawMods, err := h.meta.SearchModules(ctx, query, storage.MaxPageSize)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	data := searchData{Query: query}
	candidateMods := make([]storage.ModuleSearchResult, 0, searchSymbolModuleCap)
	seenModIDs := make(map[string]bool, searchSymbolModuleCap)
	owners := ownerNames{h: h, names: map[string]string{}}

	for _, res := range rawMods {
		if auth.CanReadModule(p, res.Module, roles[res.OwnerID], allowAnon) != nil {
			continue
		}
		owners.names[res.OwnerID] = res.OwnerName
		if len(data.Modules) < searchModuleDisplayCap {
			data.Modules = append(data.Modules, moduleRow{
				Owner:       res.OwnerName,
				Name:        res.Name,
				Description: res.Description,
				Private:     res.Visibility != storage.VisibilityPublic,
				Deprecated:  res.State == storage.ModuleStateDeprecated,
				Created:     fmtTime(res.CreateTime),
			})
		} else {
			data.ModulesTruncated = true
		}
		if len(candidateMods) < searchSymbolModuleCap && !seenModIDs[res.ID] {
			seenModIDs[res.ID] = true
			candidateMods = append(candidateMods, res)
		}
	}

	// Fill remaining symbol-search budget from recent readable modules so
	// queries matching only Protobuf symbols still discover them.
	if len(candidateMods) < searchSymbolModuleCap {
		page := storage.Page{Size: storage.MaxPageSize}
		for range searchSymbolListPages {
			if len(candidateMods) >= searchSymbolModuleCap {
				break
			}
			mods, next, err := h.reg.ListModules(ctx, registry.ListModulesInput{Page: page, Desc: true})
			if err != nil {
				h.fail(w, r, err)
				return
			}
			for _, m := range mods {
				if seenModIDs[m.ID] {
					continue
				}
				if auth.CanReadModule(p, m, roles[m.OwnerID], allowAnon) != nil {
					continue
				}
				ownerName, err := owners.name(ctx, m.OwnerID)
				if err != nil {
					h.fail(w, r, err)
					return
				}
				seenModIDs[m.ID] = true
				candidateMods = append(candidateMods, storage.ModuleSearchResult{
					Module:    m,
					OwnerName: ownerName,
				})
				if len(candidateMods) >= searchSymbolModuleCap {
					break
				}
			}
			if next == "" {
				break
			}
			page.Token = next
		}
	}

	data.Symbols, data.SymbolsTruncated = h.searchSymbols(ctx, candidateMods, query)
	h.render(w, r, http.StatusOK, "search", "Search: "+query, data)
}

func (h *Handler) principalOrgRoles(ctx context.Context, p auth.Principal) (map[string]storage.OrgRole, error) {
	roles := map[string]storage.OrgRole{}
	if !p.Authenticated() {
		return roles, nil
	}
	memberships, err := h.meta.ListUserOrgMemberships(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	for _, mem := range memberships {
		roles[mem.OrgID] = mem.Role
	}
	return roles, nil
}

// searchSymbols matches Protobuf packages, services, RPCs, messages, and enums
// across the default-label latest commits of the given already-authorized modules.
func (h *Handler) searchSymbols(ctx context.Context, mods []storage.ModuleSearchResult, query string) ([]symbolRow, bool) {
	lowerQ := strings.ToLower(query)
	var (
		out       []symbolRow
		truncated bool
	)
	add := func(sym symbolRow) bool {
		if len(out) >= searchSymbolResultCap {
			truncated = true
			return false
		}
		out = append(out, sym)
		return true
	}

	for _, cm := range mods {
		if truncated {
			break
		}
		c, err := h.reg.ResolveCommit(ctx, registry.ResourceRefInput{ID: cm.ID})
		if err != nil {
			if !errors.Is(err, storage.ErrNotFound) &&
				!errors.Is(err, registry.ErrUnauthenticated) &&
				!errors.Is(err, registry.ErrPermissionDenied) {
				h.logger.Debug("webui search: skip module commit", "module_id", cm.ID, "error", err)
			}
			continue
		}
		hasProto := false
		for _, f := range c.Files {
			if f.Type == storage.FileTypeProto {
				hasProto = true
				break
			}
		}
		if !hasProto {
			continue
		}
		entry, err := h.commitDoc(ctx, c)
		if err != nil {
			h.logger.Debug("webui search: skip commit docs", "commit_id", c.ID, "error", err)
			continue
		}

		defaultLabel := cm.DefaultLabelName
		if defaultLabel == "" {
			defaultLabel = "main"
		}
		docsBase := "/" + url.PathEscape(cm.OwnerName) + "/" + url.PathEscape(cm.Name) + "/docs/" + url.PathEscape(defaultLabel)
		isPrivate := cm.Visibility != storage.VisibilityPublic

		for _, pkg := range entry.doc.Packages {
			if pkg.Name != "" && strings.Contains(strings.ToLower(pkg.Name), lowerQ) {
				if !add(symbolRow{
					Kind:     "package",
					Name:     pkg.Name,
					FullName: pkg.Name,
					Owner:    cm.OwnerName,
					Module:   cm.Name,
					Private:  isPrivate,
					Href:     docsBase + "#pkg-" + url.PathEscape(pkg.Name),
				}) {
					break
				}
			}
			for _, svc := range pkg.Services {
				if matchSymbol(svc.Name, svc.FullName, lowerQ) {
					if !add(symbolRow{
						Kind:     "service",
						Name:     svc.Name,
						FullName: svc.FullName,
						Owner:    cm.OwnerName,
						Module:   cm.Name,
						Private:  isPrivate,
						Href:     docsBase + "#" + url.PathEscape(svc.FullName),
						Comment:  commentSnippet(svc.Comments.Leading, searchCommentSnippetRunes),
					}) {
						break
					}
				}
				for _, m := range svc.Methods {
					methodFull := svc.FullName + "." + m.Name
					if matchSymbol(m.Name, methodFull, lowerQ) {
						if !add(symbolRow{
							Kind:     "rpc",
							Name:     svc.Name + "." + m.Name,
							FullName: methodFull,
							Owner:    cm.OwnerName,
							Module:   cm.Name,
							Private:  isPrivate,
							Href:     docsBase + "#" + url.PathEscape(svc.FullName),
							Comment:  commentSnippet(m.Comments.Leading, searchCommentSnippetRunes),
						}) {
							break
						}
					}
				}
				if truncated {
					break
				}
			}
			if truncated {
				break
			}
			for _, msg := range pkg.Messages {
				if matchSymbol(msg.Name, msg.FullName, lowerQ) {
					if !add(symbolRow{
						Kind:     "message",
						Name:     msg.Name,
						FullName: msg.FullName,
						Owner:    cm.OwnerName,
						Module:   cm.Name,
						Private:  isPrivate,
						Href:     docsBase + "#" + url.PathEscape(msg.FullName),
						Comment:  commentSnippet(msg.Comments.Leading, searchCommentSnippetRunes),
					}) {
						break
					}
				}
			}
			if truncated {
				break
			}
			for _, enum := range pkg.Enums {
				if matchSymbol(enum.Name, enum.FullName, lowerQ) {
					if !add(symbolRow{
						Kind:     "enum",
						Name:     enum.Name,
						FullName: enum.FullName,
						Owner:    cm.OwnerName,
						Module:   cm.Name,
						Private:  isPrivate,
						Href:     docsBase + "#" + url.PathEscape(enum.FullName),
						Comment:  commentSnippet(enum.Comments.Leading, searchCommentSnippetRunes),
					}) {
						break
					}
				}
			}
			if truncated {
				break
			}
		}
	}
	return out, truncated
}

// matchSymbol checks whether lowerQ matches a symbol's short name, or (for
// qualified queries containing ".") its fully-qualified name.
func matchSymbol(name, fullName, lowerQ string) bool {
	if strings.Contains(strings.ToLower(name), lowerQ) {
		return true
	}
	if strings.Contains(lowerQ, ".") && strings.Contains(strings.ToLower(fullName), lowerQ) {
		return true
	}
	return false
}

// commentSnippet returns the first line of s truncated to at most maxRunes runes.
func commentSnippet(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	runes := []rune(s)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return s
}
