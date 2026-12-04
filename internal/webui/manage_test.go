package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
)

func formCSRF(t *testing.T, r response, action string) string {
	t.Helper()
	re := regexp.MustCompile(`action="` + regexp.QuoteMeta(action) + `"[^>]*>\s*<input type="hidden" name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(r.body)
	if m == nil {
		t.Fatalf("page has no csrf_token for action %q:\n%s", action, r.body)
	}
	return m[1]
}

func TestNewReservedOwnerName(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	if !auth.IsReservedOwnerName("new") || !auth.IsReservedOwnerName("NEW") {
		t.Fatal(`IsReservedOwnerName("new") = false, want true`)
	}
	if _, err := auth.CreateUser(ctx, env.meta, "new", false); err == nil {
		t.Fatal(`CreateUser("new") succeeded, want error`)
	}

	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/new", "username", "alice", "password", alicePassword)
	page := alice.get(t, "/new")
	csrf := formCSRF(t, page, "/new")

	resp := alice.post(t, "/new", url.Values{
		"csrf_token":  {csrf},
		"kind":        {"org"},
		"name":        {"new"},
		"description": {"reserved"},
	}, "Sec-Fetch-Site", "same-origin")
	if resp.status != http.StatusBadRequest {
		t.Fatalf("POST /new org=new = %d, want 400\n%s", resp.status, resp.body)
	}
	if !strings.Contains(resp.body, "reserved") {
		t.Errorf("expected reserved error in response:\n%s", resp.body)
	}
}

func TestManageNavAndSettingsLinks(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	bobTok, _, err := auth.CreateToken(ctx, env.meta, "bob", "bob-tok", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Anonymous: no New link, no module Settings tab, no org Settings button.
	anon := newBrowser(t, env.server.URL)
	wantAbsent(t, anon.get(t, "/"), "/", `href="/new"`)
	wantAbsent(t, anon.get(t, "/acme/weather"), "/acme/weather", `href="/acme/weather/settings"`)
	wantAbsent(t, anon.get(t, "/acme"), "/acme", `href="/acme/settings"`)

	// Alice (owner of acme and alice/empty): sees icon-only New button + dropdown menu item,
	// module Settings on both, org Settings on acme.
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)
	aliceHome := alice.get(t, "/")
	wantPage(t, aliceHome, "/", http.StatusOK,
		`<a class="button nav-icon-btn nav-new" href="/new" aria-label="New module or organization" title="New module or organization">`,
		`<a class="user-menu-item" role="menuitem" href="/new">New module / org</a>`,
	)
	wantAbsent(t, aliceHome, "/", `>New</a>`)
	wantPage(t, alice.get(t, "/acme/weather"), "/acme/weather", http.StatusOK, `href="/acme/weather/settings"`)
	wantPage(t, alice.get(t, "/alice/empty"), "/alice/empty", http.StatusOK, `href="/alice/empty/settings"`)
	wantPage(t, alice.get(t, "/acme"), "/acme", http.StatusOK, `href="/acme/settings"`)
	wantAbsent(t, alice.get(t, "/alice"), "/alice", `href="/alice/settings"`)

	// Bob (org member of acme, not owner): sees icon-only New button, module Settings on acme/weather,
	// does NOT see module Settings on alice/empty, does NOT see org Settings on acme.
	bob := newBrowser(t, env.server.URL)
	bob.signIn(t, "/", "token", bobTok)
	wantPage(t, bob.get(t, "/"), "/", http.StatusOK,
		`<a class="button nav-icon-btn nav-new" href="/new" aria-label="New module or organization" title="New module or organization">`,
		`<a class="user-menu-item" role="menuitem" href="/new">New module / org</a>`,
	)
	wantPage(t, bob.get(t, "/acme/weather"), "/acme/weather", http.StatusOK, `href="/acme/weather/settings"`)
	wantAbsent(t, bob.get(t, "/alice/empty"), "/alice/empty", `href="/alice/empty/settings"`)
	wantAbsent(t, bob.get(t, "/acme"), "/acme", `href="/acme/settings"`)

	// Admin: sees Settings on alice/empty and on acme.
	admin := newBrowser(t, env.server.URL)
	admin.signIn(t, "/", "token", testBootstrapToken)
	wantPage(t, admin.get(t, "/alice/empty"), "/alice/empty", http.StatusOK, `href="/alice/empty/settings"`)
	wantPage(t, admin.get(t, "/acme"), "/acme", http.StatusOK, `href="/acme/settings"`)
}

func TestManageUnauthenticatedAndHeaders(t *testing.T) {
	env := newTestEnv(t)

	for _, anonRead := range []bool{true, false} {
		name := "allow_anon_true"
		base := env.server.URL
		if !anonRead {
			name = "allow_anon_false"
			reg := registry.New(env.meta, env.blobs, registry.Options{PublicHost: testHost, AllowAnonymousRead: false})
			srv := httptest.NewServer(env.newHandler(reg, Options{}))
			t.Cleanup(srv.Close)
			base = srv.URL
		}
		t.Run(name, func(t *testing.T) {
			anon := newBrowser(t, base)

			getPaths := []string{
				"/new",
				"/acme/weather/settings",
				"/acme/secret/settings",
				"/acme/settings",
			}
			for _, p := range getPaths {
				r := anon.get(t, p)
				wantLoc := "/login?next=" + url.QueryEscape(p)
				if r.status != http.StatusSeeOther || r.header.Get("Location") != wantLoc {
					t.Fatalf("unauth GET %s = %d Location=%q, want 303 %q", p, r.status, r.header.Get("Location"), wantLoc)
				}
				if cc := r.header.Get("Cache-Control"); cc != "no-store" {
					t.Errorf("GET %s Cache-Control = %q, want no-store", p, cc)
				}
				if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
					t.Errorf("GET %s CSP = %q", p, csp)
				}
			}

			postEndpoints := []struct {
				path     string
				wantNext string
			}{
				{"/new", "/new"},
				{"/acme/weather/settings", "/acme/weather/settings"},
				{"/acme/weather/settings/delete", "/acme/weather/settings"},
				{"/acme/settings", "/acme/settings"},
				{"/acme/settings/members/add", "/acme/settings"},
				{"/acme/settings/members/role", "/acme/settings"},
				{"/acme/settings/members/remove", "/acme/settings"},
			}
			for _, ep := range postEndpoints {
				// Same-origin anonymous POST -> 303 to login.
				r := anon.post(t, ep.path, url.Values{}, "Sec-Fetch-Site", "same-origin")
				wantLoc := "/login?next=" + url.QueryEscape(ep.wantNext)
				if r.status != http.StatusSeeOther || r.header.Get("Location") != wantLoc {
					t.Fatalf("unauth POST %s = %d Location=%q, want 303 %q", ep.path, r.status, r.header.Get("Location"), wantLoc)
				}
				if cc := r.header.Get("Cache-Control"); cc != "no-store" {
					t.Errorf("POST %s Cache-Control = %q, want no-store", ep.path, cc)
				}
				// Cross-site anonymous POST -> 403.
				rCross := anon.post(t, ep.path, url.Values{}, "Sec-Fetch-Site", "cross-site")
				if rCross.status != http.StatusForbidden {
					t.Fatalf("cross-site unauth POST %s = %d, want 403", ep.path, rCross.status)
				}
			}
		})
	}

	// Method checks: PUT /new -> 405 Allow GET, HEAD, POST; POST /static/settings -> 405 Allow GET, HEAD.
	reqPut, _ := http.NewRequest(http.MethodPut, env.server.URL+"/new", nil)
	putResp := newBrowser(t, env.server.URL).do(t, reqPut, nil)
	if putResp.status != http.StatusMethodNotAllowed || putResp.header.Get("Allow") != "GET, HEAD, POST" {
		t.Fatalf("PUT /new = %d Allow=%q", putResp.status, putResp.header.Get("Allow"))
	}
	postStatic := do(t, env.server.URL, http.MethodPost, "/static/settings")
	if postStatic.status != http.StatusMethodNotAllowed || postStatic.header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /static/settings = %d Allow=%q", postStatic.status, postStatic.header.Get("Allow"))
	}
}

func TestManageCSRFAndSecFetchSiteProtection(t *testing.T) {
	env := newTestEnv(t)

	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)

	homePage := alice.get(t, "/")
	logoutCSRF := csrfToken(t, homePage)

	newPage := alice.get(t, "/new")
	newCSRF := formCSRF(t, newPage, "/new")

	modPage := alice.get(t, "/alice/empty/settings")
	modCSRF := formCSRF(t, modPage, "/alice/empty/settings")

	otherModPage := alice.get(t, "/acme/weather/settings")
	otherModCSRF := formCSRF(t, otherModPage, "/acme/weather/settings")

	orgPage := alice.get(t, "/acme/settings")
	orgCSRF := formCSRF(t, orgPage, "/acme/settings")

	if newCSRF == logoutCSRF || modCSRF == logoutCSRF || orgCSRF == logoutCSRF || modCSRF == otherModCSRF {
		t.Fatal("CSRF tokens did not remain distinct across surfaces/resources")
	}

	endpoints := []struct {
		name      string
		path      string
		validCSRF string
		wrongCSRF string
		form      url.Values
	}{
		{
			name:      "new-module",
			path:      "/new",
			validCSRF: newCSRF,
			wrongCSRF: logoutCSRF,
			form:      url.Values{"kind": {"module"}, "owner": {"alice"}, "name": {"csrfmod"}, "visibility": {"private"}},
		},
		{
			name:      "module-update",
			path:      "/alice/empty/settings",
			validCSRF: modCSRF,
			wrongCSRF: otherModCSRF,
			form:      url.Values{"description": {"hijacked"}, "visibility": {"private"}, "default_label": {"main"}},
		},
		{
			name:      "module-delete",
			path:      "/alice/empty/settings/delete",
			validCSRF: modCSRF,
			wrongCSRF: otherModCSRF,
			form:      url.Values{"confirm_name": {"empty"}},
		},
		{
			name:      "org-update",
			path:      "/acme/settings",
			validCSRF: orgCSRF,
			wrongCSRF: modCSRF,
			form:      url.Values{"description": {"hijacked"}},
		},
		{
			name:      "org-member-add",
			path:      "/acme/settings/members/add",
			validCSRF: orgCSRF,
			wrongCSRF: newCSRF,
			form:      url.Values{"username": {"admin"}, "role": {"owner"}},
		},
		{
			name:      "org-member-role",
			path:      "/acme/settings/members/role",
			validCSRF: orgCSRF,
			wrongCSRF: logoutCSRF,
			form:      url.Values{"username": {"bob"}, "role": {"owner"}},
		},
		{
			name:      "org-member-remove",
			path:      "/acme/settings/members/remove",
			validCSRF: orgCSRF,
			wrongCSRF: logoutCSRF,
			form:      url.Values{"username": {"bob"}},
		},
	}

	for _, ep := range endpoints {
		cases := []struct {
			label   string
			csrf    string
			headers []string
		}{
			{"cross-site", ep.validCSRF, []string{"Sec-Fetch-Site", "cross-site"}},
			{"missing-csrf", "", []string{"Sec-Fetch-Site", "same-origin"}},
			{"forged-csrf", forgedCSRF(ep.validCSRF), []string{"Sec-Fetch-Site", "same-origin"}},
			{"wrong-purpose-csrf", ep.wrongCSRF, []string{"Sec-Fetch-Site", "same-origin"}},
		}
		for _, tc := range cases {
			t.Run(ep.name+"/"+tc.label, func(t *testing.T) {
				vals := url.Values{}
				for k, v := range ep.form {
					vals[k] = append([]string(nil), v...)
				}
				vals.Set("csrf_token", tc.csrf)
				resp := alice.post(t, ep.path, vals, tc.headers...)
				if resp.status != http.StatusForbidden {
					t.Fatalf("POST %s (%s) = %d, want 403\n%s", ep.path, tc.label, resp.status, resp.body)
				}
				if cc := resp.header.Get("Cache-Control"); cc != "no-store" {
					t.Errorf("POST %s (%s) Cache-Control = %q, want no-store", ep.path, tc.label, cc)
				}
			})
		}
	}

	// Verify nothing was mutated by any rejected request.
	ctx := context.Background()
	if _, err := env.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{Owner: "alice", Module: "empty"}); err != nil {
		t.Fatalf("alice/empty unexpectedly deleted or missing: %v", err)
	}
	if _, err := env.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{Owner: "alice", Module: "csrfmod"}); err == nil {
		t.Fatal("alice/csrfmod unexpectedly created")
	}
}

func TestCreateModuleAndRestrictPublicToAdmins(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, env.meta, "carol", false); err != nil {
		t.Fatal(err)
	}
	carolTok, _, err := auth.CreateToken(ctx, env.meta, "carol", "carol-tok", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Default env (RestrictPublicToAdmins == false): Alice creates private personal module and public org module.
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/new", "username", "alice", "password", alicePassword)
	page := alice.get(t, "/new")
	wantPage(t, page, "/new", http.StatusOK,
		`<option value="alice" selected>alice</option>`,
		`<option value="acme">acme</option>`,
		`<option value="public">Public</option>`,
	)
	wantAbsent(t, page, "/new", `id="public-restricted-note"`)
	if cc := page.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /new Cache-Control = %q, want no-store", cc)
	}
	if csp := page.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("GET /new CSP = %q", csp)
	}
	csrf := formCSRF(t, page, "/new")

	// Create private module under alice.
	rPriv := alice.post(t, "/new", url.Values{
		"csrf_token":  {csrf},
		"kind":        {"module"},
		"owner":       {"alice"},
		"name":        {"payments"},
		"description": {"Payment APIs"},
		"visibility":  {"private"},
	}, "Sec-Fetch-Site", "same-origin")
	if rPriv.status != http.StatusSeeOther || rPriv.header.Get("Location") != "/alice/payments" {
		t.Fatalf("create private module = %d %q\n%s", rPriv.status, rPriv.header.Get("Location"), rPriv.body)
	}
	mPriv, err := env.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{Owner: "alice", Module: "payments"})
	if err != nil || mPriv.Visibility != storage.VisibilityPrivate || mPriv.Description != "Payment APIs" {
		t.Fatalf("stored private module = %+v err=%v", mPriv, err)
	}

	// Create public module under org acme.
	rPub := alice.post(t, "/new", url.Values{
		"csrf_token":  {csrf},
		"kind":        {"module"},
		"owner":       {"acme"},
		"name":        {"public-api"},
		"description": {"Public org API"},
		"visibility":  {"public"},
	}, "Sec-Fetch-Site", "same-origin")
	if rPub.status != http.StatusSeeOther || rPub.header.Get("Location") != "/acme/public-api" {
		t.Fatalf("create public org module = %d %q\n%s", rPub.status, rPub.header.Get("Location"), rPub.body)
	}
	mPub, err := env.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{Owner: "acme", Module: "public-api"})
	if err != nil || mPub.Visibility != storage.VisibilityPublic {
		t.Fatalf("stored public module = %+v err=%v", mPub, err)
	}

	// Duplicate module name -> 409.
	rDup := alice.post(t, "/new", url.Values{
		"csrf_token": {csrf},
		"kind":       {"module"},
		"owner":      {"alice"},
		"name":       {"payments"},
		"visibility": {"private"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDup.status != http.StatusConflict {
		t.Fatalf("duplicate module = %d, want 409", rDup.status)
	}

	// Carol (not a member of acme) does not see acme in dropdown and cannot create under acme.
	carol := newBrowser(t, env.server.URL)
	carol.signIn(t, "/new", "token", carolTok)
	carolPage := carol.get(t, "/new")
	wantPage(t, carolPage, "/new", http.StatusOK, `<option value="carol" selected>carol</option>`)
	wantAbsent(t, carolPage, "/new", `<option value="acme"`)
	carolCSRF := formCSRF(t, carolPage, "/new")
	rDenied := carol.post(t, "/new", url.Values{
		"csrf_token": {carolCSRF},
		"kind":       {"module"},
		"owner":      {"acme"},
		"name":       {"sneaky"},
		"visibility": {"private"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDenied.status != http.StatusForbidden {
		t.Fatalf("non-member create under org = %d, want 403", rDenied.status)
	}

	// Now enable RestrictPublicToAdmins.
	restrictedReg := registry.New(env.meta, env.blobs, registry.Options{
		PublicHost:             testHost,
		AllowAnonymousRead:     true,
		RestrictPublicToAdmins: true,
	})
	restrictedSrv := httptest.NewServer(env.newHandler(restrictedReg, Options{}))
	t.Cleanup(restrictedSrv.Close)

	aliceR := newBrowser(t, restrictedSrv.URL)
	aliceR.signIn(t, "/new", "username", "alice", "password", alicePassword)
	rPage := aliceR.get(t, "/new")
	wantPage(t, rPage, "/new", http.StatusOK,
		`<option value="public" disabled>Public (administrators only)</option>`,
		`id="public-restricted-note"`,
	)
	rCSRF := formCSRF(t, rPage, "/new")

	// Non-admin crafting visibility=public is rejected server-side with 403.
	rRejectPub := aliceR.post(t, "/new", url.Values{
		"csrf_token": {rCSRF},
		"kind":       {"module"},
		"owner":      {"alice"},
		"name":       {"forbidden-pub"},
		"visibility": {"public"},
	}, "Sec-Fetch-Site", "same-origin")
	if rRejectPub.status != http.StatusForbidden {
		t.Fatalf("non-admin public module with RestrictPublicToAdmins = %d, want 403\n%s", rRejectPub.status, rRejectPub.body)
	}
	if _, err := restrictedReg.ResolveModuleRef(ctx, registry.ModuleRefInput{Owner: "alice", Module: "forbidden-pub"}); err == nil {
		t.Fatal("forbidden-pub was unexpectedly created")
	}

	// Non-admin can still create a private module.
	rAllowPriv := aliceR.post(t, "/new", url.Values{
		"csrf_token": {rCSRF},
		"kind":       {"module"},
		"owner":      {"alice"},
		"name":       {"allowed-priv"},
		"visibility": {"private"},
	}, "Sec-Fetch-Site", "same-origin")
	if rAllowPriv.status != http.StatusSeeOther || rAllowPriv.header.Get("Location") != "/alice/allowed-priv" {
		t.Fatalf("non-admin private module with RestrictPublicToAdmins = %d %q", rAllowPriv.status, rAllowPriv.header.Get("Location"))
	}

	// Admin sees unlocked public option and can create a public module.
	adminR := newBrowser(t, restrictedSrv.URL)
	adminR.signIn(t, "/new", "token", testBootstrapToken)
	adminPage := adminR.get(t, "/new")
	wantPage(t, adminPage, "/new", http.StatusOK, `<option value="public">Public</option>`)
	wantAbsent(t, adminPage, "/new", `id="public-restricted-note"`)
	adminCSRF := formCSRF(t, adminPage, "/new")
	rAdminPub := adminR.post(t, "/new", url.Values{
		"csrf_token": {adminCSRF},
		"kind":       {"module"},
		"owner":      {"acme"},
		"name":       {"admin-pub"},
		"visibility": {"public"},
	}, "Sec-Fetch-Site", "same-origin")
	if rAdminPub.status != http.StatusSeeOther || rAdminPub.header.Get("Location") != "/acme/admin-pub" {
		t.Fatalf("admin public module with RestrictPublicToAdmins = %d %q", rAdminPub.status, rAdminPub.header.Get("Location"))
	}
}

func TestCreateAndManageOrganization(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, env.meta, "carol", false); err != nil {
		t.Fatal(err)
	}
	bobTok, _, err := auth.CreateToken(ctx, env.meta, "bob", "bob-tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	carolTok, _, err := auth.CreateToken(ctx, env.meta, "carol", "carol-tok", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Alice creates a new org via POST /new.
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/new", "username", "alice", "password", alicePassword)
	page := alice.get(t, "/new")
	csrf := formCSRF(t, page, "/new")

	rCreate := alice.post(t, "/new", url.Values{
		"csrf_token":  {csrf},
		"kind":        {"org"},
		"name":        {"widgets"},
		"description": {"Widget makers"},
	}, "Sec-Fetch-Site", "same-origin")
	if rCreate.status != http.StatusSeeOther || rCreate.header.Get("Location") != "/widgets" {
		t.Fatalf("create org = %d %q\n%s", rCreate.status, rCreate.header.Get("Location"), rCreate.body)
	}

	// Org page shows description and Settings button for Alice (the new org's owner).
	wantPage(t, alice.get(t, "/widgets"), "/widgets", http.StatusOK,
		"Widget makers", `href="/widgets/settings"`,
	)

	// Duplicate org name -> 409.
	rDup := alice.post(t, "/new", url.Values{
		"csrf_token": {csrf},
		"kind":       {"org"},
		"name":       {"widgets"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDup.status != http.StatusConflict {
		t.Fatalf("duplicate org = %d, want 409", rDup.status)
	}

	// Non-owner org member (Bob on acme) and non-member (Carol on widgets) are rejected with 403.
	bob := newBrowser(t, env.server.URL)
	bob.signIn(t, "/", "token", bobTok)
	if r := bob.get(t, "/acme/settings"); r.status != http.StatusForbidden {
		t.Fatalf("non-owner member GET /acme/settings = %d, want 403", r.status)
	}
	if r := bob.post(t, "/acme/settings", url.Values{"description": {"nope"}}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("non-owner member POST /acme/settings = %d, want 403", r.status)
	}
	if r := bob.post(t, "/acme/settings/members/add", url.Values{"username": {"carol"}, "role": {"member"}}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("non-owner member POST /acme/settings/members/add = %d, want 403", r.status)
	}

	carol := newBrowser(t, env.server.URL)
	carol.signIn(t, "/", "token", carolTok)
	if r := carol.get(t, "/widgets/settings"); r.status != http.StatusForbidden {
		t.Fatalf("non-member GET /widgets/settings = %d, want 403", r.status)
	}

	// User profile (not an org) returns 404 on /alice/settings.
	if r := alice.get(t, "/alice/settings"); r.status != http.StatusNotFound {
		t.Fatalf("GET /alice/settings (user, not org) = %d, want 404", r.status)
	}

	// Alice opens /widgets/settings, updates description, adds/promotes/removes members.
	settingsPage := alice.get(t, "/widgets/settings")
	wantPage(t, settingsPage, "/widgets/settings", http.StatusOK,
		"Widget makers", `id="org-member-list"`, "alice",
	)
	if cc := settingsPage.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /widgets/settings Cache-Control = %q, want no-store", cc)
	}
	if csp := settingsPage.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("GET /widgets/settings CSP = %q", csp)
	}
	orgCSRF := formCSRF(t, settingsPage, "/widgets/settings")

	// Update org description.
	rDesc := alice.post(t, "/widgets/settings", url.Values{
		"csrf_token":  {orgCSRF},
		"description": {"Precision widgets"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDesc.status != http.StatusSeeOther || rDesc.header.Get("Location") != "/widgets/settings?saved=description" {
		t.Fatalf("update org description = %d %q", rDesc.status, rDesc.header.Get("Location"))
	}
	wantPage(t, alice.get(t, "/widgets"), "/widgets", http.StatusOK, "Precision widgets")

	// Cannot demote or remove the last owner (Alice).
	rDemoteLast := alice.post(t, "/widgets/settings/members/role", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"alice"},
		"role":       {"member"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDemoteLast.status != http.StatusConflict {
		t.Fatalf("demote last owner = %d, want 409", rDemoteLast.status)
	}
	rRemoveLast := alice.post(t, "/widgets/settings/members/remove", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"alice"},
	}, "Sec-Fetch-Site", "same-origin")
	if rRemoveLast.status != http.StatusConflict {
		t.Fatalf("remove last owner = %d, want 409", rRemoveLast.status)
	}

	// Adding nonexistent user -> 400.
	rUnknown := alice.post(t, "/widgets/settings/members/add", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"nobody"},
		"role":       {"member"},
	}, "Sec-Fetch-Site", "same-origin")
	if rUnknown.status != http.StatusBadRequest {
		t.Fatalf("add nonexistent user = %d, want 400", rUnknown.status)
	}

	// Add Carol as member.
	rAdd := alice.post(t, "/widgets/settings/members/add", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"carol"},
		"role":       {"member"},
	}, "Sec-Fetch-Site", "same-origin")
	if rAdd.status != http.StatusSeeOther || rAdd.header.Get("Location") != "/widgets/settings?saved=member" {
		t.Fatalf("add member = %d %q", rAdd.status, rAdd.header.Get("Location"))
	}
	wantPage(t, alice.get(t, "/widgets/settings"), "/widgets/settings", http.StatusOK, `href="/carol"`)

	// Promote Carol to owner.
	rPromote := alice.post(t, "/widgets/settings/members/role", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"carol"},
		"role":       {"owner"},
	}, "Sec-Fetch-Site", "same-origin")
	if rPromote.status != http.StatusSeeOther {
		t.Fatalf("promote member = %d", rPromote.status)
	}
	// Now Carol can access /widgets/settings!
	if r := carol.get(t, "/widgets/settings"); r.status != http.StatusOK {
		t.Fatalf("promoted owner GET /widgets/settings = %d, want 200", r.status)
	}

	// Remove Carol.
	rRemove := alice.post(t, "/widgets/settings/members/remove", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"carol"},
	}, "Sec-Fetch-Site", "same-origin")
	if rRemove.status != http.StatusSeeOther {
		t.Fatalf("remove member = %d", rRemove.status)
	}
	wantAbsent(t, alice.get(t, "/widgets/settings"), "/widgets/settings", `href="/carol"`)
	if r := carol.get(t, "/widgets/settings"); r.status != http.StatusForbidden {
		t.Fatalf("removed member GET /widgets/settings = %d, want 403", r.status)
	}

	// Site admin can manage org even without membership.
	admin := newBrowser(t, env.server.URL)
	admin.signIn(t, "/widgets/settings", "token", testBootstrapToken)
	adminPage := admin.get(t, "/widgets/settings")
	if adminPage.status != http.StatusOK {
		t.Fatalf("admin GET /widgets/settings = %d, want 200", adminPage.status)
	}
	adminCSRF := formCSRF(t, adminPage, "/widgets/settings")
	rAdminUpdate := admin.post(t, "/widgets/settings", url.Values{
		"csrf_token":  {adminCSRF},
		"description": {"Admin updated widgets"},
	}, "Sec-Fetch-Site", "same-origin")
	if rAdminUpdate.status != http.StatusSeeOther {
		t.Fatalf("admin update org = %d, want 303", rAdminUpdate.status)
	}
}

func TestModuleSettingsUpdateAndDelete(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, env.meta, "carol", false); err != nil {
		t.Fatal(err)
	}
	bobTok, _, err := auth.CreateToken(ctx, env.meta, "bob", "bob-tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	carolTok, _, err := auth.CreateToken(ctx, env.meta, "carol", "carol-tok", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Non-writers are rejected with 403.
	bob := newBrowser(t, env.server.URL)
	bob.signIn(t, "/", "token", bobTok)
	if r := bob.get(t, "/alice/empty/settings"); r.status != http.StatusForbidden {
		t.Fatalf("non-writer GET /alice/empty/settings = %d, want 403", r.status)
	}
	if r := bob.post(t, "/alice/empty/settings", url.Values{
		"description": {"nope"}, "visibility": {"private"}, "default_label": {"main"},
	}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("non-writer POST /alice/empty/settings = %d, want 403", r.status)
	}
	if r := bob.post(t, "/alice/empty/settings/delete", url.Values{
		"confirm_name": {"empty"},
	}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("non-writer POST /alice/empty/settings/delete = %d, want 403", r.status)
	}

	carol := newBrowser(t, env.server.URL)
	carol.signIn(t, "/", "token", carolTok)
	if r := carol.get(t, "/acme/weather/settings"); r.status != http.StatusForbidden {
		t.Fatalf("non-member GET /acme/weather/settings = %d, want 403", r.status)
	}
	if r := carol.get(t, "/acme/secret/settings"); r.status != http.StatusForbidden {
		t.Fatalf("non-member GET /acme/secret/settings = %d, want 403", r.status)
	}

	// Nonexistent module -> 404 for authenticated user.
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)
	if r := alice.get(t, "/alice/does-not-exist/settings"); r.status != http.StatusNotFound {
		t.Fatalf("GET nonexistent module settings = %d, want 404", r.status)
	}

	// Alice updates description, URL, visibility, and default label of alice/empty.
	page := alice.get(t, "/alice/empty/settings")
	wantPage(t, page, "/alice/empty/settings", http.StatusOK,
		`action="/alice/empty/settings"`,
		`action="/alice/empty/settings/delete"`,
		`value="main"`,
	)
	if cc := page.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET module settings Cache-Control = %q, want no-store", cc)
	}
	if csp := page.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("GET module settings CSP = %q", csp)
	}
	csrf := formCSRF(t, page, "/alice/empty/settings")

	// Invalid URL rejected with 400.
	rBadURL := alice.post(t, "/alice/empty/settings", url.Values{
		"csrf_token":    {csrf},
		"description":   {"Updated"},
		"url":           {"javascript:alert(1)"},
		"visibility":    {"private"},
		"default_label": {"main"},
	}, "Sec-Fetch-Site", "same-origin")
	if rBadURL.status != http.StatusBadRequest {
		t.Fatalf("invalid URL update = %d, want 400", rBadURL.status)
	}

	// Valid update persists all fields.
	rSave := alice.post(t, "/alice/empty/settings", url.Values{
		"csrf_token":    {csrf},
		"description":   {"Empty starter module"},
		"url":           {"https://example.com/empty"},
		"visibility":    {"private"},
		"default_label": {"v2"},
	}, "Sec-Fetch-Site", "same-origin")
	if rSave.status != http.StatusSeeOther || rSave.header.Get("Location") != "/alice/empty/settings?saved=1" {
		t.Fatalf("update module = %d %q\n%s", rSave.status, rSave.header.Get("Location"), rSave.body)
	}
	updated, err := env.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{Owner: "alice", Module: "empty"})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Description != "Empty starter module" || updated.URL != "https://example.com/empty" ||
		updated.Visibility != storage.VisibilityPrivate || updated.DefaultLabelName != "v2" {
		t.Fatalf("updated module = %+v", updated)
	}

	// RestrictPublicToAdmins enforcement on module settings.
	restrictedReg := registry.New(env.meta, env.blobs, registry.Options{
		PublicHost:             testHost,
		AllowAnonymousRead:     true,
		RestrictPublicToAdmins: true,
	})
	restrictedSrv := httptest.NewServer(env.newHandler(restrictedReg, Options{}))
	t.Cleanup(restrictedSrv.Close)

	aliceR := newBrowser(t, restrictedSrv.URL)
	aliceR.signIn(t, "/alice/empty/settings", "username", "alice", "password", alicePassword)
	rPrivPage := aliceR.get(t, "/alice/empty/settings")
	wantPage(t, rPrivPage, "/alice/empty/settings", http.StatusOK,
		`<option value="public" disabled>Public (administrators only)</option>`,
		`id="public-restricted-note"`,
	)
	rPrivCSRF := formCSRF(t, rPrivPage, "/alice/empty/settings")

	// Non-admin cannot flip private -> public.
	rFlipPub := aliceR.post(t, "/alice/empty/settings", url.Values{
		"csrf_token":    {rPrivCSRF},
		"description":   {"Trying to publish"},
		"url":           {""},
		"visibility":    {"public"},
		"default_label": {"v2"},
	}, "Sec-Fetch-Site", "same-origin")
	if rFlipPub.status != http.StatusForbidden {
		t.Fatalf("non-admin flip to public = %d, want 403", rFlipPub.status)
	}

	// Non-admin CAN still edit description of an already-public module (acme/weather) without changing visibility.
	rWeatherPage := aliceR.get(t, "/acme/weather/settings")
	rWeatherCSRF := formCSRF(t, rWeatherPage, "/acme/weather/settings")
	rWeatherSave := aliceR.post(t, "/acme/weather/settings", url.Values{
		"csrf_token":    {rWeatherCSRF},
		"description":   {"Weather forecasts v2"},
		"url":           {""},
		"visibility":    {"public"},
		"default_label": {"main"},
	}, "Sec-Fetch-Site", "same-origin")
	if rWeatherSave.status != http.StatusSeeOther {
		t.Fatalf("non-admin edit already-public module description = %d\n%s", rWeatherSave.status, rWeatherSave.body)
	}

	// Admin CAN flip private -> public.
	adminR := newBrowser(t, restrictedSrv.URL)
	adminR.signIn(t, "/alice/empty/settings", "token", testBootstrapToken)
	adminModPage := adminR.get(t, "/alice/empty/settings")
	adminModCSRF := formCSRF(t, adminModPage, "/alice/empty/settings")
	rAdminPub := adminR.post(t, "/alice/empty/settings", url.Values{
		"csrf_token":    {adminModCSRF},
		"description":   {"Published by admin"},
		"url":           {""},
		"visibility":    {"public"},
		"default_label": {"v2"},
	}, "Sec-Fetch-Site", "same-origin")
	if rAdminPub.status != http.StatusSeeOther {
		t.Fatalf("admin flip to public = %d\n%s", rAdminPub.status, rAdminPub.body)
	}

	// Delete module: depended-on module (acme/geo) fails with 409 Conflict.
	geoPage := alice.get(t, "/acme/geo/settings")
	geoCSRF := formCSRF(t, geoPage, "/acme/geo/settings")
	rDelInUse := alice.post(t, "/acme/geo/settings/delete", url.Values{
		"csrf_token":   {geoCSRF},
		"confirm_name": {"geo"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDelInUse.status != http.StatusConflict {
		t.Fatalf("delete in-use module = %d, want 409\n%s", rDelInUse.status, rDelInUse.body)
	}

	// Delete module: wrong confirmation name -> 400 and module survives.
	rDelWrong := alice.post(t, "/alice/empty/settings/delete", url.Values{
		"csrf_token":   {csrf},
		"confirm_name": {"wrong-name"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDelWrong.status != http.StatusBadRequest {
		t.Fatalf("delete with wrong confirm_name = %d, want 400", rDelWrong.status)
	}
	if _, err := env.reg.ResolveModuleRef(ctx, registry.ModuleRefInput{Owner: "alice", Module: "empty"}); err != nil {
		t.Fatalf("alice/empty deleted despite wrong confirmation: %v", err)
	}

	// Delete module: exact confirmation name -> 303 to /alice and module is gone.
	rDelOK := alice.post(t, "/alice/empty/settings/delete", url.Values{
		"csrf_token":   {csrf},
		"confirm_name": {"empty"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDelOK.status != http.StatusSeeOther || rDelOK.header.Get("Location") != "/alice" {
		t.Fatalf("delete module = %d %q\n%s", rDelOK.status, rDelOK.header.Get("Location"), rDelOK.body)
	}
	if r := alice.get(t, "/alice/empty"); r.status != http.StatusNotFound {
		t.Fatalf("GET deleted module = %d, want 404", r.status)
	}
}

func TestOrgViewerRoleWebUI(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, env.meta, "carol", false); err != nil {
		t.Fatal(err)
	}
	carolTok, _, err := auth.CreateToken(ctx, env.meta, "carol", "carol-tok", 0)
	if err != nil {
		t.Fatal(err)
	}

	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/acme/settings", "username", "alice", "password", alicePassword)
	settingsPage := alice.get(t, "/acme/settings")
	wantPage(t, settingsPage, "/acme/settings", http.StatusOK,
		`<option value="viewer">viewer</option>`,
		`<option value="member"`,
		`<option value="owner"`,
	)
	orgCSRF := formCSRF(t, settingsPage, "/acme/settings")

	// Cannot demote the last owner to viewer.
	rDemoteLast := alice.post(t, "/acme/settings/members/role", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"alice"},
		"role":       {"viewer"},
	}, "Sec-Fetch-Site", "same-origin")
	if rDemoteLast.status != http.StatusConflict {
		t.Fatalf("demote last owner to viewer = %d, want 409", rDemoteLast.status)
	}

	// Owner adds Carol as viewer.
	rAdd := alice.post(t, "/acme/settings/members/add", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"carol"},
		"role":       {"viewer"},
	}, "Sec-Fetch-Site", "same-origin")
	if rAdd.status != http.StatusSeeOther || rAdd.header.Get("Location") != "/acme/settings?saved=member" {
		t.Fatalf("add viewer = %d %q\n%s", rAdd.status, rAdd.header.Get("Location"), rAdd.body)
	}
	wantPage(t, alice.get(t, "/acme/settings"), "/acme/settings", http.StatusOK,
		`<option value="viewer" selected>viewer</option>`,
	)
	wantPage(t, alice.get(t, "/acme"), "/acme", http.StatusOK, "carol", "viewer")

	// Carol signs in as viewer of acme.
	carol := newBrowser(t, env.server.URL)
	carol.signIn(t, "/", "token", carolTok)

	// Viewer CAN read private org module pages and search results, but sees no Settings links.
	secretPage := carol.get(t, "/acme/secret")
	wantPage(t, secretPage, "/acme/secret", http.StatusOK, "secret", "badge private")
	wantAbsent(t, secretPage, "/acme/secret", `href="/acme/secret/settings"`)
	wantAbsent(t, carol.get(t, "/acme/weather"), "/acme/weather", `href="/acme/weather/settings"`)
	wantPage(t, carol.get(t, "/acme/secret/commits"), "/acme/secret/commits", http.StatusOK, "secret")
	wantPage(t, carol.get(t, "/acme/secret/labels"), "/acme/secret/labels", http.StatusOK, "main")
	wantPage(t, carol.get(t, "/acme/secret/files/main"), "/acme/secret/files/main", http.StatusOK, "secret.proto")
	wantPage(t, carol.get(t, "/acme/secret/docs/main"), "/acme/secret/docs/main", http.StatusOK, "Classified")
	wantPage(t, carol.get(t, "/search?q=secret"), "/search?q=secret", http.StatusOK, "acme/secret")
	orgPage := carol.get(t, "/acme")
	wantPage(t, orgPage, "/acme", http.StatusOK, "secret", "viewer")
	wantAbsent(t, orgPage, "/acme", `href="/acme/settings"`)

	// Viewer does NOT see acme in /new writable owners dropdown and cannot create modules under acme.
	newPage := carol.get(t, "/new")
	wantPage(t, newPage, "/new", http.StatusOK, `<option value="carol" selected>carol</option>`)
	wantAbsent(t, newPage, "/new", `<option value="acme"`)
	newCSRF := formCSRF(t, newPage, "/new")
	rCreate := carol.post(t, "/new", url.Values{
		"csrf_token": {newCSRF},
		"kind":       {"module"},
		"owner":      {"acme"},
		"name":       {"viewer-mod"},
		"visibility": {"private"},
	}, "Sec-Fetch-Site", "same-origin")
	if rCreate.status != http.StatusForbidden {
		t.Fatalf("viewer POST /new under acme = %d, want 403\n%s", rCreate.status, rCreate.body)
	}

	// Viewer DOES see acme in /settings/tokens accessible owners dropdown.
	tokPage := carol.get(t, "/settings/tokens")
	wantPage(t, tokPage, "/settings/tokens", http.StatusOK, `<option value="acme"`)

	// Viewer CANNOT access module settings, delete modules, or manage org settings/members.
	if r := carol.get(t, "/acme/secret/settings"); r.status != http.StatusForbidden {
		t.Fatalf("viewer GET /acme/secret/settings = %d, want 403", r.status)
	}
	if r := carol.post(t, "/acme/secret/settings", url.Values{
		"description": {"nope"}, "visibility": {"private"}, "default_label": {"main"},
	}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("viewer POST /acme/secret/settings = %d, want 403", r.status)
	}
	if r := carol.post(t, "/acme/secret/settings/delete", url.Values{
		"confirm_name": {"secret"},
	}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("viewer POST /acme/secret/settings/delete = %d, want 403", r.status)
	}
	if r := carol.get(t, "/acme/settings"); r.status != http.StatusForbidden {
		t.Fatalf("viewer GET /acme/settings = %d, want 403", r.status)
	}
	if r := carol.post(t, "/acme/settings", url.Values{"description": {"nope"}}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("viewer POST /acme/settings = %d, want 403", r.status)
	}
	if r := carol.post(t, "/acme/settings/members/add", url.Values{"username": {"bob"}, "role": {"viewer"}}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("viewer POST /acme/settings/members/add = %d, want 403", r.status)
	}
	if r := carol.post(t, "/acme/settings/members/role", url.Values{"username": {"carol"}, "role": {"owner"}}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("viewer POST /acme/settings/members/role = %d, want 403", r.status)
	}
	if r := carol.post(t, "/acme/settings/members/remove", url.Values{"username": {"alice"}}, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusForbidden {
		t.Fatalf("viewer POST /acme/settings/members/remove = %d, want 403", r.status)
	}

	// Promoting Carol from viewer to member grants write access and shows acme in /new.
	rPromote := alice.post(t, "/acme/settings/members/role", url.Values{
		"csrf_token": {orgCSRF},
		"username":   {"carol"},
		"role":       {"member"},
	}, "Sec-Fetch-Site", "same-origin")
	if rPromote.status != http.StatusSeeOther {
		t.Fatalf("promote viewer to member = %d", rPromote.status)
	}
	wantPage(t, carol.get(t, "/new"), "/new", http.StatusOK, `<option value="acme">acme</option>`)
	if r := carol.get(t, "/acme/secret/settings"); r.status != http.StatusOK {
		t.Fatalf("promoted member GET /acme/secret/settings = %d, want 200", r.status)
	}
}
