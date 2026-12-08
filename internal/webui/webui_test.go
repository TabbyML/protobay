package webui

import (
	"context"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/blobfs"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
)

const testHost = "bsr.example.com"

const unitsProto = `syntax = "proto3";

package acme.units.v1;

// Unit is a measurement unit.
enum Unit {
  UNIT_UNSPECIFIED = 0;
  UNIT_METRIC = 1;
}
`

const geoProto = `syntax = "proto3";

package acme.geo.v1;

import "acme/units/v1/units.proto";

// Point is a WGS84 coordinate.
message Point {
  double lat = 1;
  double lng = 2;
  acme.units.v1.Unit unit = 3;
}
`

const weatherProtoV1 = `syntax = "proto3";

package acme.weather.v1;

import "acme/geo/v1/geo.proto";

// WeatherService serves forecasts.
service WeatherService {
  // GetForecast returns one forecast.
  rpc GetForecast(GetForecastRequest) returns (Forecast);
}

message GetForecastRequest {
  acme.geo.v1.Point location = 1;
}

// Forecast says <script>alert("pwned")</script> & more.
message Forecast {
  string summary = 1; // <b>trailing</b>
}
`

// weatherProtoV2 adds a streaming RPC; the second weather commit moves label main.
const weatherProtoV2 = weatherProtoV1 + `
service AlertService {
  rpc WatchAlerts(GetForecastRequest) returns (stream Forecast);
}
`

const weatherReadme = "# Weather\n\nForecast API. <img src=x onerror=alert(1)>\n"

const secretProto = `syntax = "proto3";

package acme.secret.v1;

// TOPSECRET payload.
message Classified {
  string codename = 1;
}
`

// evilPath is a file name crafted to break out of HTML attributes and text.
const evilPath = `evil/"><img src=x onerror=alert(1)>.proto`

type testEnv struct {
	meta      *sqlite.Store
	blobs     *blobfs.Store
	reg       *registry.Service
	handler   *Handler
	server    *httptest.Server
	adminTok  string
	unitsC    storage.Commit
	geoC      storage.Commit
	weatherC1 storage.Commit
	weatherC2 storage.Commit
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "protobay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	env := &testEnv{meta: meta, blobs: blobs}

	alice, err := auth.CreateUser(ctx, meta, "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CreateUser(ctx, meta, "bob", false); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.EnsureAdmin(ctx, meta, "admin"); err != nil {
		t.Fatal(err)
	}
	if env.adminTok, _, err = auth.CreateToken(ctx, meta, "admin", "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AdminCreateOrganization(ctx, meta, "acme", "Acme Corp", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AdminPutOrgMember(ctx, meta, "acme", "bob", storage.OrgRoleMember); err != nil {
		t.Fatal(err)
	}

	env.reg = registry.New(meta, blobs, registry.Options{PublicHost: testHost, AllowAnonymousRead: true})
	actx := auth.WithPrincipal(ctx, auth.Principal{UserID: alice.ID, Username: alice.Username})
	mod := func(owner, name string, vis storage.Visibility, desc string) {
		t.Helper()
		if _, err := env.reg.CreateModules(actx, []registry.CreateModuleInput{{
			Owner: registry.OwnerRefInput{Name: owner}, Name: name, Visibility: vis, Description: desc,
		}}); err != nil {
			t.Fatalf("CreateModules %s/%s: %v", owner, name, err)
		}
	}
	mod("acme", "units", storage.VisibilityPublic, "Measurement units")
	mod("acme", "geo", storage.VisibilityPublic, "Geo primitives")
	mod("acme", "weather", storage.VisibilityPublic, "Weather forecasts")
	mod("acme", "secret", storage.VisibilityPrivate, "Hidden module")
	mod("acme", "xss", storage.VisibilityPublic, "")
	mod("alice", "empty", storage.VisibilityPublic, "")

	file := func(p, body string) digest.File { return digest.File{Path: p, Content: []byte(body)} }
	content := func(module string, files ...digest.File) registry.UploadContent {
		return registry.UploadContent{Module: registry.ModuleRefInput{Owner: "acme", Module: module}, Files: files}
	}
	upload := func(in registry.UploadInput) []storage.Commit {
		t.Helper()
		commits, err := env.reg.Upload(actx, in)
		if err != nil {
			t.Fatalf("Upload: %v", err)
		}
		return commits
	}
	weather1 := content("weather",
		file("acme/weather/v1/weather.proto", weatherProtoV1),
		file("README.md", weatherReadme),
		file("LICENSE", "Apache-2.0 <license>\n"),
	)
	weather1.Labels = []registry.LabelRefInput{{Name: "main"}, {Name: "v1"}}
	first := upload(registry.UploadInput{Contents: []registry.UploadContent{
		content("units", file("acme/units/v1/units.proto", unitsProto)),
		content("geo", file("acme/geo/v1/geo.proto", geoProto)),
		weather1,
	}})
	env.unitsC, env.geoC, env.weatherC1 = first[0], first[1], first[2]
	env.weatherC2 = upload(registry.UploadInput{
		Contents: []registry.UploadContent{content("weather",
			file("acme/weather/v1/weather.proto", weatherProtoV2),
			file("README.md", weatherReadme),
			file("LICENSE", "Apache-2.0 <license>\n"),
		)},
		DepCommitIDs: []string{env.geoC.ID, env.unitsC.ID},
	})[0]
	upload(registry.UploadInput{Contents: []registry.UploadContent{content("secret", file("acme/secret/v1/secret.proto", secretProto))}})
	upload(registry.UploadInput{Contents: []registry.UploadContent{content("xss", file(evilPath, "syntax = \"proto3\";\npackage evil;\n"))}})

	if err := meta.SetUserPasswordHash(ctx, alice.ID, testPasswordHash(t, alicePassword), time.Now()); err != nil {
		t.Fatal(err)
	}
	env.handler = env.newHandler(env.reg, Options{})
	env.server = httptest.NewServer(env.handler)
	t.Cleanup(env.server.Close)
	return env
}

// newHandler returns a Web UI handler over reg with the test defaults: token
// sign-in through an authenticator that also accepts testBootstrapToken, and
// no delay after failed sign-ins.
func (e *testEnv) newHandler(reg *registry.Service, opts Options) *Handler {
	opts.Title = "Test Registry"
	opts.PublicHost = testHost
	opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	opts.Authenticator = auth.NewAuthenticator(e.meta, auth.Config{AdminToken: testBootstrapToken, AdminUsername: "admin"})
	h := New(reg, e.meta, opts)
	h.signInFailDelay = 0
	return h
}

type response struct {
	status int
	header http.Header
	body   string
}

func (e *testEnv) get(t *testing.T, path string, headers ...string) response {
	t.Helper()
	return do(t, e.server.URL, http.MethodGet, path, headers...)
}

func do(t *testing.T, base, method, path string, headers ...string) response {
	t.Helper()
	req, err := http.NewRequest(method, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

func wantPage(t *testing.T, r response, path string, status int, contains ...string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("GET %s = %d, want %d\n%s", path, r.status, status, r.body)
	}
	for _, s := range contains {
		if !strings.Contains(r.body, s) {
			t.Errorf("GET %s: body missing %q", path, s)
		}
	}
}

func wantAbsent(t *testing.T, r response, path string, absent ...string) {
	t.Helper()
	for _, s := range absent {
		if strings.Contains(r.body, s) {
			t.Errorf("GET %s: body unexpectedly contains %q", path, s)
		}
	}
}

func TestRoutesRender(t *testing.T) {
	env := newTestEnv(t)
	w1, w2 := env.weatherC1.ID, env.weatherC2.ID

	cases := []struct {
		path     string
		contains []string
	}{
		{"/", []string{"Test Registry", `href="/acme"`, "acme/weather", "acme/geo", "Weather forecasts", `id="signin-banner"`, `id="theme-toggle"`, "browse in the web UI, or push modules with the <code>buf</code> CLI and an access token"}},
		{"/acme", []string{"organization", "acme/weather", "acme/units", "acme/xss", `id="member-list"`, `href="/alice"`, "owner", `href="/bob"`, "member"}},
		{"/alice", []string{"user", "alice/empty"}},
		{"/acme/weather", []string{
			"Weather forecasts", "README.md", "# Weather", "Apache-2.0 &lt;license&gt;",
			"version: v2\ndeps:\n  - bsr.example.com/acme/weather",
			"buf export bsr.example.com/acme/weather", "name: bsr.example.com/acme/weather", "buf push",
			`href="/acme/weather/files/main/acme/weather/v1/weather.proto"`, shortID(w2),
			`href="/acme/weather/docs/main"`, `href="/acme/weather/deps/main"`,
		}},
		{"/alice/empty", []string{"no commits on its default label"}},
		{"/acme/weather/commits", []string{`id="commit-list"`, shortID(w1), shortID(w2), "b5:", "alice", `href="/acme/weather/labels/main"`, `href="/acme/weather/labels/v1"`}},
		{"/acme/weather/labels", []string{`id="label-list"`, "main", "v1", "default", shortID(w1), shortID(w2)}},
		{"/acme/weather/labels/main", []string{`id="label-history"`, shortID(w1), shortID(w2), "alice"}},
		{"/acme/weather/labels/v1", []string{shortID(w1)}},
		{"/acme/weather/files/main", []string{`class="tree"`, "LICENSE", "README.md", "weather.proto"}},
		{"/acme/weather/files/main/acme", []string{"weather.proto"}},
		{"/acme/weather/files/" + w1, []string{"weather.proto", shortID(w1)}},
		{"/acme/weather/files/main/acme/weather/v1/weather.proto", []string{`id="source"`, `id="L1"`, `href="#L1"`, "service AlertService", "?raw=1"}},
		{"/acme/weather/files/v1/acme/weather/v1/weather.proto", []string{"service WeatherService"}},
		{"/acme/weather/deps/main", []string{`id="dep-graph"`, `id="dep-tree"`, `id="dep-list"`, "acme/geo", "acme/units", "2 total", "1 direct"}},
		{"/acme/weather/docs/main", []string{
			`id="acme.weather.v1.WeatherService"`, "GetForecast", "AlertService", "WatchAlerts",
			`<span class="stream">stream</span>`, "GetForecast returns one forecast.",
			`href="#acme.weather.v1.Forecast"`,
			`href="/acme/geo/docs/` + env.geoC.ID + `#acme.geo.v1.Point"`,
		}},
		{"/acme/weather/docs/" + w1, []string{"WeatherService", shortID(w1)}},
		{"/acme/geo/docs/main", []string{`id="acme.geo.v1.Point"`, `href="/acme/units/docs/` + env.unitsC.ID + `#acme.units.v1.Unit"`}},
		{"/acme/units/deps/main", []string{"no dependencies"}},
	}
	for _, tc := range cases {
		r := env.get(t, tc.path)
		wantPage(t, r, tc.path, http.StatusOK, tc.contains...)
		if ct := r.header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("GET %s: Content-Type %q", tc.path, ct)
		}
		wantAbsent(t, r, tc.path, "acme/secret", "TOPSECRET", "Hidden module")
	}

	// v1 points at the first commit, which lacks AlertService.
	wantAbsent(t, env.get(t, "/acme/weather/docs/v1"), "/acme/weather/docs/v1", "AlertService")
	// Older commits page link appears only with more commits than a page; HEAD works.
	if r := do(t, env.server.URL, http.MethodHead, "/acme/weather"); r.status != http.StatusOK || r.body != "" {
		t.Fatalf("HEAD = %d %q", r.status, r.body)
	}
}

// TestNoticeBanner checks the config-driven notice banner renders on every page
// only when webui.notice is set, and that its text is HTML-escaped.
func TestNoticeBanner(t *testing.T) {
	env := newTestEnv(t)

	// Default: no notice configured, so no banner on any page.
	for _, p := range []string{"/", "/acme", "/acme/weather", "/nope/nope"} {
		wantAbsent(t, env.get(t, p), p, `class="container notice-banner" role="note"`)
	}

	const notice = `Public demo — data may be reset. <b>Be nice</b>`
	srv := httptest.NewServer(env.newHandler(env.reg, Options{Notice: notice}))
	defer srv.Close()

	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/", http.StatusOK},
		{"/acme", http.StatusOK},
		{"/acme/weather", http.StatusOK},
		{"/nope/nope", http.StatusNotFound},
	} {
		r := do(t, srv.URL, http.MethodGet, tc.path)
		wantPage(t, r, tc.path, tc.status, `class="container notice-banner" role="note"`, "Public demo — data may be reset.")
		// Template auto-escaping keeps the notice plain text.
		wantAbsent(t, r, tc.path, "<b>Be nice</b>")
	}
}

// TestFooterNote checks the config-driven footer note is appended to the footer
// sentence on every page only when webui.footer_note is set, and that the
// default footer text is unchanged when it is empty.
func TestFooterNote(t *testing.T) {
	env := newTestEnv(t)

	const defaultFooter = `browse in the web UI, or push modules with the <code>buf</code> CLI and an access token`
	const note = `public modules and orgs are admin-only on this demo`

	// Default: no footer note configured, so the default footer sentence is
	// unchanged and the note text appears nowhere.
	for _, p := range []string{"/", "/acme", "/nope/nope"} {
		r := env.get(t, p)
		if !strings.Contains(r.body, defaultFooter) {
			t.Errorf("GET %s: footer missing default sentence", p)
		}
		wantAbsent(t, r, p, note)
	}

	srv := httptest.NewServer(env.newHandler(env.reg, Options{FooterNote: note}))
	defer srv.Close()

	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/", http.StatusOK},
		{"/acme", http.StatusOK},
		{"/nope/nope", http.StatusNotFound},
	} {
		r := do(t, srv.URL, http.MethodGet, tc.path)
		wantPage(t, r, tc.path, tc.status, defaultFooter+" · "+note)
	}
}

func TestRawFileExactBytes(t *testing.T) {
	env := newTestEnv(t)
	path := "/acme/weather/files/main/acme/weather/v1/weather.proto?raw=1"
	r := env.get(t, path)
	if r.status != http.StatusOK || r.body != weatherProtoV2 {
		t.Fatalf("raw = %d, body mismatch:\n%s", r.status, r.body)
	}
	if ct := r.header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("raw Content-Type = %q", ct)
	}
	if r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("raw response missing nosniff")
	}
	readme := env.get(t, "/acme/weather/files/main/README.md?raw=1")
	if readme.body != weatherReadme {
		t.Fatalf("raw README = %q", readme.body)
	}
	if r := env.get(t, "/acme/weather/files/main/acme?raw=1"); r.status != http.StatusNotFound {
		t.Fatalf("raw directory = %d, want 404", r.status)
	}
}

func TestDependencyGraphSVG(t *testing.T) {
	env := newTestEnv(t)
	r := env.get(t, "/acme/weather/deps/main")
	wantPage(t, r, "deps", http.StatusOK)
	start := strings.Index(r.body, `<svg id="dep-graph"`)
	if start < 0 {
		t.Fatal("no inline dep-graph svg")
	}
	endRel := strings.Index(r.body[start:], "</svg>")
	if endRel < 0 {
		t.Fatal("unterminated dep-graph svg")
	}
	svg := r.body[start : start+endRel]
	// Root + one node per transitive dep (geo, units).
	if n := strings.Count(svg, `<g class="node`); n != 3 {
		t.Errorf("svg nodes = %d, want 3", n)
	}
	// One edge per direct dependency edge: weather->geo, geo->units.
	if n := strings.Count(svg, `<line class="edge"`); n != 2 {
		t.Errorf("svg edges = %d, want 2", n)
	}
	for _, id := range []string{env.weatherC2.ID, env.geoC.ID, env.unitsC.ID} {
		if !strings.Contains(svg, shortID(id)) {
			t.Errorf("svg missing commit %s", id)
		}
	}
	if !strings.Contains(svg, `href="/acme/geo/docs/`+env.geoC.ID+`"`) {
		t.Error("svg node not linked to its module docs")
	}
	// List fallback nests units under geo under weather.
	tree := r.body[strings.Index(r.body, `id="dep-tree"`):]
	iw, ig, iu := strings.Index(tree, "acme/weather"), strings.Index(tree, "acme/geo"), strings.Index(tree, "acme/units")
	if iw < 0 || ig < iw || iu < ig {
		t.Errorf("dep tree order weather=%d geo=%d units=%d", iw, ig, iu)
	}
}

func TestPrivateModuleIsNotDisclosed(t *testing.T) {
	env := newTestEnv(t)
	missing := env.get(t, "/acme/nonexistent")
	if missing.status != http.StatusNotFound {
		t.Fatalf("missing module = %d", missing.status)
	}
	paths := []string{
		"/acme/secret",
		"/acme/secret/commits",
		"/acme/secret/labels",
		"/acme/secret/labels/main",
		"/acme/secret/files/main",
		"/acme/secret/files/main/acme/secret/v1/secret.proto",
		"/acme/secret/files/main/acme/secret/v1/secret.proto?raw=1",
		"/acme/secret/deps/main",
		"/acme/secret/docs/main",
	}
	for _, p := range paths {
		for _, hdr := range [][]string{nil, {"Authorization", "Bearer " + env.adminTok}} {
			r := env.get(t, p, hdr...)
			if r.status != http.StatusNotFound {
				t.Fatalf("GET %s (headers %v) = %d, want 404", p, hdr, r.status)
			}
			wantAbsent(t, r, p, "TOPSECRET", "secret.proto", "Hidden module", "Classified")
			if r.body != missing.body {
				t.Errorf("GET %s: 404 page differs from a nonexistent module's", p)
			}
		}
	}
	for _, p := range []string{"/", "/acme"} {
		wantAbsent(t, env.get(t, p), p, "acme/secret", "Hidden module")
	}
}

func TestNotFound(t *testing.T) {
	env := newTestEnv(t)
	for _, p := range []string{
		"/nobody",
		"/nobody/weather",
		"/acme/nope",
		"/acme/weather/bogus",
		"/acme/weather/files/nolabel",
		"/acme/weather/files/main/missing.proto",
		"/acme/weather/files/main/acme/weather/v1/weather.proto/extra",
		"/acme/weather/docs/nolabel",
		"/acme/weather/deps/nolabel",
		"/acme/weather/labels/nolabel",
		"/acme/weather/commits?page=!!bad",
		"/alice/empty/files/main",
		"/acme/weather/",
		"/static/missing.css",
		"/a/b/c/d/e/f/g/h",
	} {
		r := env.get(t, p)
		wantPage(t, r, p, http.StatusNotFound, "Not found", "<!doctype html>")
	}
	r := do(t, env.server.URL, http.MethodPost, "/acme/weather")
	if r.status != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", r.status)
	}
}

func TestOutputIsEscaped(t *testing.T) {
	env := newTestEnv(t)

	docs := env.get(t, "/acme/weather/docs/main")
	wantPage(t, docs, "docs", http.StatusOK, `&lt;script&gt;alert(&#34;pwned&#34;)&lt;/script&gt; &amp; more.`, "&lt;b&gt;trailing&lt;/b&gt;")
	wantAbsent(t, docs, "docs", `<script>alert`, "<b>trailing")

	src := env.get(t, "/acme/weather/files/main/acme/weather/v1/weather.proto")
	wantPage(t, src, "source", http.StatusOK, "&lt;script&gt;alert(")
	wantAbsent(t, src, "source", `<script>alert`)

	overview := env.get(t, "/acme/weather")
	wantPage(t, overview, "overview", http.StatusOK, "&lt;img src=x onerror=alert(1)&gt;")
	wantAbsent(t, overview, "overview", "<img src=x")

	for _, p := range []string{"/acme/xss", "/acme/xss/files/main", "/acme/xss/files/main/evil", "/acme/xss/docs/main"} {
		r := env.get(t, p)
		wantPage(t, r, p, http.StatusOK)
		wantAbsent(t, r, p, "<img src=x", `"><img`)
	}
	tree := env.get(t, "/acme/xss/files/main/evil")
	wantPage(t, tree, "evil tree", http.StatusOK, "&#34;&gt;&lt;img src=x onerror=alert(1)&gt;.proto", `href="/acme/xss/files/main/evil/%22%3E%3Cimg%20src=x%20onerror=alert%281%29%3E.proto"`)
	viewer := env.get(t, "/acme/xss/files/main/evil/%22%3E%3Cimg%20src=x%20onerror=alert%281%29%3E.proto")
	wantPage(t, viewer, "evil file", http.StatusOK, "package evil;")
	wantAbsent(t, viewer, "evil file", "<img src=x")
}

func TestSecurityHeaders(t *testing.T) {
	env := newTestEnv(t)
	for _, p := range []string{"/", "/acme/weather/docs/main", "/nope/nope", "/static/app.css"} {
		r := env.get(t, p)
		if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("GET %s: CSP = %q", p, csp)
		}
		if r.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s: missing nosniff", p)
		}
	}
}

func TestStaticAssets(t *testing.T) {
	env := newTestEnv(t)
	home := env.get(t, "/")
	for _, name := range []string{"app.css", "app.js", "theme.js"} {
		ref := regexp.MustCompile(`/static/` + regexp.QuoteMeta(name) + `\?v=[0-9a-f]{12}`).FindString(home.body)
		if ref == "" {
			t.Fatalf("layout does not reference hashed %s", name)
		}
		r := env.get(t, ref)
		if r.status != http.StatusOK || r.header.Get("Cache-Control") != "public, max-age=3600" || r.body == "" {
			t.Fatalf("GET %s = %d cache=%q", ref, r.status, r.header.Get("Cache-Control"))
		}
	}
	wantPage(t, home, "/", http.StatusOK,
		`<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">`,
		`<img src="/static/favicon.svg" alt="" class="brand-icon" width="22" height="22">`,
	)
	if ct := env.get(t, "/static/app.css").header.Get("Content-Type"); ct != "text/css; charset=utf-8" {
		t.Errorf("css Content-Type = %q", ct)
	}
	if ct := env.get(t, "/static/app.js").header.Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Errorf("js Content-Type = %q", ct)
	}
	if r := env.get(t, "/static/theme.js"); r.status != http.StatusOK || r.header.Get("Content-Type") != "text/javascript; charset=utf-8" || !strings.Contains(r.body, "dataset.theme") {
		t.Errorf("theme.js = %d ct=%q", r.status, r.header.Get("Content-Type"))
	}
	if r := env.get(t, "/static/favicon.svg"); r.status != http.StatusOK || r.header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(r.body, "<svg") {
		t.Errorf("favicon.svg = %d ct=%q", r.status, r.header.Get("Content-Type"))
	}
}

func TestHomeDirectoryPrivacyAndNavPolish(t *testing.T) {
	env := newTestEnv(t)

	// Anonymous visitor: sees sign-in banner, accent nav Sign in button, icon-only theme toggle,
	// embedded icon-only search button, public modules & orgs, but NEVER the all-users directory.
	anon := env.get(t, "/")
	wantPage(t, anon, "/", http.StatusOK,
		`id="signin-banner"`,
		`class="button primary nav-signin" href="/login">Sign in</a>`,
		`class="nav-search-btn" aria-label="Search" title="Search"`,
		`class="button nav-icon-btn theme-toggle" id="theme-toggle" aria-label="Toggle color theme" title="Toggle light/dark theme"`,
		`<svg class="icon-sun"`,
		`<svg class="icon-moon"`,
		`href="/acme"`,
		"acme/weather",
		"alice/empty",
	)
	wantAbsent(t, anon, "/",
		`id="user-list"`,
		`href="/bob"`,
		`href="/admin"`,
		`<details class="user-menu">`,
		`class="button nav-search-btn">Search</button>`,
		`id="theme-toggle" aria-label="Toggle color theme" title="Toggle light/dark theme">Theme</button>`,
	)

	// theme.js keeps the button icon-only (never overwrites textContent) and syncs aria-label + title.
	themeJS := env.get(t, "/static/theme.js")
	wantPage(t, themeJS, "/static/theme.js", http.StatusOK,
		`btn.setAttribute("aria-label", label);`,
		`btn.setAttribute("title", label);`,
	)
	wantAbsent(t, themeJS, "/static/theme.js", "textContent", "☀ Light", "☾ Dark")

	// app.css swaps sun/moon SVG visibility via [data-theme] and prefers-color-scheme,
	// and styles the embedded search button and nav icon buttons.
	css := env.get(t, "/static/app.css")
	wantPage(t, css, "/static/app.css", http.StatusOK,
		`.nav-search-btn {`,
		`.nav-new svg { display: block; }`,
		`.button.nav-icon-btn {`,
		`.button.theme-toggle svg.icon-sun { display: none; }`,
		`.button.theme-toggle svg.icon-moon { display: block; }`,
		`:root:not([data-theme="light"]) .button.theme-toggle svg.icon-sun { display: block; }`,
		`:root:not([data-theme="light"]) .button.theme-toggle svg.icon-moon { display: none; }`,
		`:root[data-theme="dark"] .button.theme-toggle svg.icon-sun { display: block; }`,
		`:root[data-theme="dark"] .button.theme-toggle svg.icon-moon { display: none; }`,
	)
	wantAbsent(t, css, "/static/app.css",
		`.button.nav-icon-btn svg`,
	)

	// Non-admin signed-in user (alice): sees icon-only plus New link, dropdown menu (New module / org,
	// Profile, Tokens, Sign out), her own modules, accessible private modules, orgs, and NO all-users
	// directory or sign-in banner.
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)
	aliceHome := alice.get(t, "/")
	wantPage(t, aliceHome, "/", http.StatusOK,
		`<a class="button nav-icon-btn nav-new" href="/new" aria-label="New module or organization" title="New module or organization">`,
		`<path d="M12 5v14M5 12h14"/>`,
		`<details class="user-menu">`,
		`id="viewer-name">alice<`,
		`<a class="user-menu-item" role="menuitem" href="/new">New module / org</a>`,
		`href="/alice">Profile</a>`,
		`href="/settings/tokens">Tokens</a>`,
		`action="/logout"`,
		`id="theme-toggle"`,
		`id="my-module-list"`,
		"alice/empty",
		"acme/secret",
		`href="/acme"`,
	)
	wantAbsent(t, aliceHome, "/",
		`id="signin-banner"`,
		`id="user-list"`,
		`href="/bob"`,
		`href="/admin"`,
		`class="button nav-new" href="/new">New</a>`,
	)

	// Org member list on /{org} remains visible to non-admins and anonymous visitors.
	wantPage(t, env.get(t, "/acme"), "/acme", http.StatusOK, `id="member-list"`, `href="/alice"`, `href="/bob"`)

	// Admin user: sees full user directory on "/".
	admin := newBrowser(t, env.server.URL)
	admin.signIn(t, "/", "token", testBootstrapToken)
	adminHome := admin.get(t, "/")
	wantPage(t, adminHome, "/", http.StatusOK, `id="user-list"`, `href="/alice"`, `href="/bob"`, `href="/admin"`)
	wantAbsent(t, adminHome, "/", `id="signin-banner"`)
}

// TestTemplatesHaveNoInlineScriptsOrStyles keeps the CSP default-src 'self' valid.
func TestTemplatesHaveNoInlineScriptsOrStyles(t *testing.T) {
	scriptTag := regexp.MustCompile(`(?i)<script[^>]*>`)
	inlineHandler := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	err := fs.WalkDir(embedded, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := embedded.ReadFile(p)
		if err != nil {
			return err
		}
		s := string(b)
		for _, tag := range scriptTag.FindAllString(s, -1) {
			if !strings.Contains(tag, "src=") {
				t.Errorf("%s: inline script %q", p, tag)
			}
		}
		lower := strings.ToLower(s)
		if strings.Contains(lower, "style=") || strings.Contains(lower, "<style") {
			t.Errorf("%s: inline style", p)
		}
		if m := inlineHandler.FindString(s); m != "" {
			t.Errorf("%s: inline event handler %q", p, m)
		}
		if strings.Contains(lower, "javascript:") {
			t.Errorf("%s: javascript: URL", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAnonymousReadDisabledRedirectsToLogin(t *testing.T) {
	env := newTestEnv(t)
	reg := registry.New(env.meta, env.blobs, registry.Options{PublicHost: testHost, AllowAnonymousRead: false})
	srv := httptest.NewServer(env.newHandler(reg, Options{}))
	defer srv.Close()
	anon := newBrowser(t, srv.URL)
	for _, p := range []string{"/", "/acme", "/acme/weather", "/acme/weather/docs/main", "/acme/secret", "/nobody", "/acme/weather/files/main?raw=1"} {
		r := anon.get(t, p, "Authorization", "Bearer "+env.adminTok)
		if r.status != http.StatusSeeOther || r.header.Get("Location") != "/login?next="+url.QueryEscape(p) {
			t.Fatalf("GET %s = %d Location=%q, want 303 to sign-in", p, r.status, r.header.Get("Location"))
		}
		wantAbsent(t, r, p, "Weather forecasts", "acme/weather")
	}
	if r := anon.get(t, "/static/app.css"); r.status != http.StatusOK {
		t.Fatalf("static with anonymous read disabled = %d", r.status)
	}
	wantPage(t, anon.get(t, "/login?next=%2Facme%2Fsecret"), "/login", http.StatusOK, `name="next" value="/acme/secret"`)

	alice := newBrowser(t, srv.URL)
	if r := alice.signIn(t, "/acme/secret", "username", "alice", "password", alicePassword); r.header.Get("Location") != "/acme/secret" {
		t.Fatalf("sign-in redirect = %q, want /acme/secret", r.header.Get("Location"))
	}
	wantPage(t, alice.get(t, "/"), "/", http.StatusOK, "acme/weather", "acme/secret")
	wantPage(t, alice.get(t, "/acme/weather/docs/main"), "docs", http.StatusOK, "WeatherService")
	wantPage(t, alice.get(t, "/acme/secret"), "/acme/secret", http.StatusOK, "Hidden module")
	wantPage(t, alice.get(t, "/nobody"), "/nobody", http.StatusNotFound, "Not found")
}

// TestMountedAlongsideOtherRoutes registers "/" next to Connect-style, health,
// JSON API and OAuth2 patterns and checks each still reaches its own handler.
func TestMountedAlongsideOtherRoutes(t *testing.T) {
	env := newTestEnv(t)
	mux := http.NewServeMux()
	tag := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "handler:"+name) })
	}
	mux.Handle("/healthz", tag("healthz"))
	mux.Handle("/readyz", tag("readyz"))
	mux.Handle("/buf.registry.module.v1.ModuleService/", tag("connect"))
	mux.Handle("/buf.alpha.registry.v1alpha1.AuthnService/", tag("authn"))
	mux.Handle("/api/v1/", tag("api"))
	mux.Handle("/oauth2/", tag("oauth2"))
	mux.Handle("/", env.handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for path, want := range map[string]string{
		"/healthz": "handler:healthz",
		"/readyz":  "handler:readyz",
		"/buf.registry.module.v1.ModuleService/GetModules":         "handler:connect",
		"/buf.alpha.registry.v1alpha1.AuthnService/GetCurrentUser": "handler:authn",
		"/api/v1/orgs/acme/members":                                "handler:api",
		"/oauth2/device/registration":                              "handler:oauth2",
	} {
		r := do(t, srv.URL, http.MethodPost, path)
		if r.body != want {
			t.Errorf("POST %s = %q, want %q", path, r.body, want)
		}
	}
	if r := do(t, srv.URL, http.MethodGet, "/acme/weather"); r.status != http.StatusOK || !strings.Contains(r.body, "Weather forecasts") {
		t.Errorf("GET /acme/weather via shared mux = %d", r.status)
	}
}

func TestDocsAreCachedByCommit(t *testing.T) {
	env := newTestEnv(t)
	env.get(t, "/acme/weather/docs/main")
	env.get(t, "/acme/weather/docs/"+env.weatherC2.ID)
	if n := env.handler.docs.Len(); n != 1 {
		t.Fatalf("doc cache entries = %d, want 1 (label and commit id share a commit)", n)
	}
	env.get(t, "/acme/weather/docs/v1")
	if n := env.handler.docs.Len(); n != 2 {
		t.Fatalf("doc cache entries = %d, want 2", n)
	}
}

func TestDocsTablesWrappedAndStyledForOverflow(t *testing.T) {
	env := newTestEnv(t)

	// Service RPC tables and message field tables in weather docs are wrapped.
	weather := env.get(t, "/acme/weather/docs/main")
	wantPage(t, weather, "/acme/weather/docs/main", http.StatusOK,
		`<div class="table-wrap">`+"\n        "+`<table class="table rpcs">`,
		`<div class="table-wrap">`+"\n        "+`<table class="table fields">`,
	)
	if gotWraps, gotTables := strings.Count(weather.body, `<div class="table-wrap">`), strings.Count(weather.body, `<table class="table `); gotWraps != gotTables || gotTables == 0 {
		t.Errorf("weather docs table-wrap count = %d, table count = %d (want equal and > 0)", gotWraps, gotTables)
	}

	// Enum value tables in units docs are wrapped.
	units := env.get(t, "/acme/units/docs/main")
	wantPage(t, units, "/acme/units/docs/main", http.StatusOK,
		`<div class="table-wrap">`+"\n        "+`<table class="table values">`,
	)
	if gotWraps, gotTables := strings.Count(units.body, `<div class="table-wrap">`), strings.Count(units.body, `<table class="table `); gotWraps != gotTables || gotTables == 0 {
		t.Errorf("units docs table-wrap count = %d, table count = %d (want equal and > 0)", gotWraps, gotTables)
	}

	// Every table in docs.html template is wrapped in .table-wrap.
	tmplBytes, err := embedded.ReadFile("templates/docs.html")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := string(tmplBytes)
	if gotWraps, gotTables := strings.Count(tmpl, `<div class="table-wrap">`), strings.Count(tmpl, `<table class="table `); gotWraps != gotTables || gotTables == 0 {
		t.Errorf("templates/docs.html table-wrap count = %d, table count = %d", gotWraps, gotTables)
	}

	// CSS contains overflow containment and wrapping rules for docs layout & tables.
	css := env.get(t, "/static/app.css")
	wantPage(t, css, "/static/app.css", http.StatusOK,
		".table-wrap { max-width: 100%; overflow-x: auto; }",
		".doc-body { min-width: 0; }",
		".docs .table { table-layout: fixed; width: 100%; }",
		".docs .table td { overflow-wrap: anywhere; }",
		".type { font-family: var(--mono); font-size: 13px; overflow-wrap: anywhere; }",
	)
}

func TestLRUCacheEvicts(t *testing.T) {
	c := newLRUCache[int](2)
	c.Add("a", 1)
	c.Add("b", 2)
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatal("a missing")
	}
	c.Add("c", 3) // evicts b (least recently used)
	if _, ok := c.Get("b"); ok {
		t.Fatal("b not evicted")
	}
	if _, ok := c.Get("a"); !ok {
		t.Fatal("a evicted")
	}
	c.Add("a", 10)
	if v, _ := c.Get("a"); v != 10 || c.Len() != 2 {
		t.Fatalf("update: a=%d len=%d", v, c.Len())
	}
}
