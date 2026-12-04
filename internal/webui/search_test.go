package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
)

func TestSearchNavFormAndEmptyPrompt(t *testing.T) {
	env := newTestEnv(t)

	// Top nav bar search form appears across pages with embedded magnifying-glass icon button.
	for _, p := range []string{"/", "/acme", "/acme/weather", "/search"} {
		r := env.get(t, p)
		wantPage(t, r, p, http.StatusOK,
			`action="/search" method="get"`,
			`name="q"`,
			`<button type="submit" class="nav-search-btn" aria-label="Search" title="Search">`,
			`<circle cx="11" cy="11" r="8"/>`,
			`<path d="m21 21-4.35-4.35"/>`,
		)
		wantAbsent(t, r, p, `class="button nav-search-btn">Search</button>`)
	}

	// Empty and whitespace-only queries render the empty search prompt.
	for _, p := range []string{"/search", "/search?q=", "/search?q=%20%09%20"} {
		r := env.get(t, p)
		wantPage(t, r, p, http.StatusOK, `id="search-empty-prompt"`)
		wantAbsent(t, r, p, `id="search-module-list"`, `id="search-symbol-list"`, "acme/secret")
	}
}

func TestSearchPublicModulesByOwnerNameAndDescription(t *testing.T) {
	env := newTestEnv(t)

	// Match by module name (case-insensitive).
	r := env.get(t, "/search?q=WEATHER")
	wantPage(t, r, "/search?q=WEATHER", http.StatusOK,
		`id="search-module-list"`,
		`href="/acme/weather"`,
		"acme/weather",
		"Weather forecasts",
	)
	wantAbsent(t, r, "/search?q=WEATHER", "acme/secret", "acme/units")

	// Match by description (case-insensitive).
	r = env.get(t, "/search?q=measurement")
	wantPage(t, r, "/search?q=measurement", http.StatusOK,
		`href="/acme/units"`,
		"Measurement units",
	)
	wantAbsent(t, r, "/search?q=measurement", "acme/weather", "acme/secret")

	// Match by owner name returns public modules under that owner, never private.
	r = env.get(t, "/search?q=acme")
	wantPage(t, r, "/search?q=acme", http.StatusOK,
		"acme/units",
		"acme/geo",
		"acme/weather",
		"acme/xss",
	)
	wantAbsent(t, r, "/search?q=acme", "acme/secret", "Hidden module", "Classified")

	// Match by owner/module.
	r = env.get(t, "/search?q=acme/geo")
	wantPage(t, r, "/search?q=acme/geo", http.StatusOK, `href="/acme/geo"`, "Geo primitives")
	wantAbsent(t, r, "/search?q=acme/geo", "acme/weather", "acme/secret")
}

func TestSearchPrivateModuleVisibility(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Add bob's password so he can sign in as an acme org member.
	bob, err := env.meta.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.meta.SetUserPasswordHash(ctx, bob.ID, testPasswordHash(t, "bob-password"), time.Now()); err != nil {
		t.Fatal(err)
	}

	// Create charlie (non-member of acme, non-admin) with his own private module.
	charlie, err := auth.CreateUser(ctx, env.meta, "charlie", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.meta.SetUserPasswordHash(ctx, charlie.ID, testPasswordHash(t, "charlie-password"), time.Now()); err != nil {
		t.Fatal(err)
	}
	cctx := auth.WithPrincipal(ctx, auth.Principal{UserID: charlie.ID, Username: charlie.Username})
	if _, err := env.reg.CreateModules(cctx, []registry.CreateModuleInput{{
		Owner:       registry.OwnerRefInput{Name: "charlie"},
		Name:        "vault",
		Visibility:  storage.VisibilityPrivate,
		Description: "Charlie private vault",
	}}); err != nil {
		t.Fatal(err)
	}
	const vaultProto = `syntax = "proto3";
package charlie.vault.v1;
message SecretKey {
  string key_id = 1;
}
`
	if _, err := env.reg.Upload(cctx, registry.UploadInput{
		Contents: []registry.UploadContent{{
			Module: registry.ModuleRefInput{Owner: "charlie", Module: "vault"},
			Files:  []digest.File{{Path: "charlie/vault/v1/vault.proto", Content: []byte(vaultProto)}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Anonymous user (even with Authorization header) NEVER sees private modules or their symbols.
	for _, q := range []string{"secret", "Hidden", "Classified", "vault", "SecretKey"} {
		for _, hdrs := range [][]string{nil, {"Authorization", "Bearer " + env.adminTok}} {
			r := env.get(t, "/search?q="+url.QueryEscape(q), hdrs...)
			wantPage(t, r, "/search?q="+q, http.StatusOK)
			wantAbsent(t, r, "/search?q="+q,
				"acme/secret", "Hidden module", "acme.secret.v1.Classified",
				"charlie/vault", "Charlie private vault", "charlie.vault.v1.SecretKey",
			)
		}
	}

	// Non-member (charlie) sees his own private module + symbol, NEVER acme/secret.
	charlieB := newBrowser(t, env.server.URL)
	charlieB.signIn(t, "/", "username", "charlie", "password", "charlie-password")

	r := charlieB.get(t, "/search?q=vault")
	wantPage(t, r, "charlie vault", http.StatusOK,
		"charlie/vault",
		"Charlie private vault",
		`href="/charlie/vault/docs/main#pkg-charlie.vault.v1"`,
	)
	r = charlieB.get(t, "/search?q=SecretKey")
	wantPage(t, r, "charlie SecretKey", http.StatusOK,
		"charlie.vault.v1.SecretKey",
		`href="/charlie/vault/docs/main#charlie.vault.v1.SecretKey"`,
	)
	for _, q := range []string{"secret", "Hidden", "Classified"} {
		r = charlieB.get(t, "/search?q="+url.QueryEscape(q))
		wantPage(t, r, "charlie "+q, http.StatusOK)
		wantAbsent(t, r, "charlie "+q, "acme/secret", "Hidden module", "acme.secret.v1.Classified")
	}

	// Org owner (alice) sees acme/secret + Classified, NEVER charlie/vault.
	aliceB := newBrowser(t, env.server.URL)
	aliceB.signIn(t, "/", "username", "alice", "password", alicePassword)
	r = aliceB.get(t, "/search?q=secret")
	wantPage(t, r, "alice secret", http.StatusOK, "acme/secret", "Hidden module")
	wantAbsent(t, r, "alice secret", "charlie/vault", "SecretKey")
	r = aliceB.get(t, "/search?q=Classified")
	wantPage(t, r, "alice Classified", http.StatusOK,
		"acme.secret.v1.Classified",
		`href="/acme/secret/docs/main#acme.secret.v1.Classified"`,
	)
	r = aliceB.get(t, "/search?q=vault")
	wantAbsent(t, r, "alice vault", "charlie/vault", "SecretKey")

	// Org member (bob) sees acme/secret + Classified, NEVER charlie/vault.
	bobB := newBrowser(t, env.server.URL)
	bobB.signIn(t, "/", "username", "bob", "password", "bob-password")
	r = bobB.get(t, "/search?q=Classified")
	wantPage(t, r, "bob Classified", http.StatusOK,
		"acme.secret.v1.Classified",
		`href="/acme/secret/docs/main#acme.secret.v1.Classified"`,
	)
	r = bobB.get(t, "/search?q=secret")
	wantPage(t, r, "bob secret", http.StatusOK, "acme/secret", "Hidden module")
	wantAbsent(t, r, "bob secret", "charlie/vault", "SecretKey")

	// Admin sees BOTH acme/secret and charlie/vault and their symbols.
	adminB := newBrowser(t, env.server.URL)
	adminB.signIn(t, "/", "token", testBootstrapToken)
	r = adminB.get(t, "/search?q=Classified")
	wantPage(t, r, "admin Classified", http.StatusOK,
		"acme.secret.v1.Classified",
		`href="/acme/secret/docs/main#acme.secret.v1.Classified"`,
	)
	r = adminB.get(t, "/search?q=SecretKey")
	wantPage(t, r, "admin SecretKey", http.StatusOK,
		"charlie.vault.v1.SecretKey",
		`href="/charlie/vault/docs/main#charlie.vault.v1.SecretKey"`,
	)
}

func TestSearchProtobufSymbolDiscovery(t *testing.T) {
	env := newTestEnv(t)

	cases := []struct {
		query    string
		contains []string
	}{
		{
			query: "WeatherService",
			contains: []string{
				`id="search-symbol-list"`,
				"acme.weather.v1.WeatherService",
				`href="/acme/weather/docs/main#acme.weather.v1.WeatherService"`,
				"WeatherService serves forecasts.",
			},
		},
		{
			query: "WatchAlerts",
			contains: []string{
				"acme.weather.v1.AlertService.WatchAlerts",
				`href="/acme/weather/docs/main#acme.weather.v1.AlertService"`,
			},
		},
		{
			query: "Point",
			contains: []string{
				"acme.geo.v1.Point",
				`href="/acme/geo/docs/main#acme.geo.v1.Point"`,
				"Point is a WGS84 coordinate.",
			},
		},
		{
			query: "acme.geo.v1.Point",
			contains: []string{
				"acme.geo.v1.Point",
				`href="/acme/geo/docs/main#acme.geo.v1.Point"`,
			},
		},
		{
			query: "Unit",
			contains: []string{
				"acme.units.v1.Unit",
				`href="/acme/units/docs/main#acme.units.v1.Unit"`,
			},
		},
		{
			query: "acme.geo.v1",
			contains: []string{
				`href="/acme/geo/docs/main#pkg-acme.geo.v1"`,
			},
		},
	}
	for _, tc := range cases {
		r := env.get(t, "/search?q="+url.QueryEscape(tc.query))
		wantPage(t, r, "/search?q="+tc.query, http.StatusOK, tc.contains...)
		wantAbsent(t, r, "/search?q="+tc.query, "acme/secret", "Classified")
	}

	// Symbol comment containing HTML/script is properly escaped.
	r := env.get(t, "/search?q=Forecast")
	wantPage(t, r, "/search?q=Forecast", http.StatusOK,
		`href="/acme/weather/docs/main#acme.weather.v1.Forecast"`,
		`&lt;script&gt;alert(&#34;pwned&#34;)&lt;/script&gt;`,
	)
	wantAbsent(t, r, "/search?q=Forecast", `<script>alert`)
}

func TestSearchEscapesLikeWildcardsAndXSS(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	alice, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	actx := auth.WithPrincipal(ctx, auth.Principal{UserID: alice.ID, Username: alice.Username})
	for _, mod := range []struct {
		name string
		desc string
	}{
		{"rate_limit", `100% uptime SLA a\b`},
		{"ratexlimit", "No percent or underscore here"},
	} {
		if _, err := env.reg.CreateModules(actx, []registry.CreateModuleInput{{
			Owner:       registry.OwnerRefInput{Name: "acme"},
			Name:        mod.name,
			Visibility:  storage.VisibilityPublic,
			Description: mod.desc,
		}}); err != nil {
			t.Fatal(err)
		}
	}

	// '%' must NOT act as wildcard returning every module.
	r := env.get(t, "/search?q="+url.QueryEscape("%"))
	wantPage(t, r, "/search?q=%", http.StatusOK, "acme/rate_limit", "100% uptime SLA")
	wantAbsent(t, r, "/search?q=%", "acme/ratexlimit", "acme/weather", "acme/geo")

	// '_' must NOT match 'x'.
	r = env.get(t, "/search?q="+url.QueryEscape("rate_limit"))
	wantPage(t, r, "/search?q=rate_limit", http.StatusOK, "acme/rate_limit")
	wantAbsent(t, r, "/search?q=rate_limit", "acme/ratexlimit")

	// '\' escape character is also escaped cleanly.
	r = env.get(t, "/search?q="+url.QueryEscape(`a\b`))
	wantPage(t, r, `/search?q=a\b`, http.StatusOK, "acme/rate_limit")
	wantAbsent(t, r, `/search?q=a\b`, "acme/ratexlimit", "acme/weather")

	// Query XSS is escaped.
	r = env.get(t, "/search?q="+url.QueryEscape(`"><script>alert(1)</script>`))
	wantPage(t, r, "xss query", http.StatusOK, `&lt;script&gt;alert(1)&lt;/script&gt;`)
	wantAbsent(t, r, "xss query", `<script>alert(1)</script>`)
}

func TestSearchAnonymousReadDisabledRedirects(t *testing.T) {
	env := newTestEnv(t)
	reg := registry.New(env.meta, env.blobs, registry.Options{PublicHost: testHost, AllowAnonymousRead: false})
	srv := httptest.NewServer(env.newHandler(reg, Options{}))
	defer srv.Close()

	anon := newBrowser(t, srv.URL)
	p := "/search?q=weather"
	r := anon.get(t, p)
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/login?next="+url.QueryEscape(p) {
		t.Fatalf("GET %s = %d Location=%q, want 303 to login", p, r.status, r.header.Get("Location"))
	}
	wantAbsent(t, r, p, "acme/weather", "WeatherService")
}
