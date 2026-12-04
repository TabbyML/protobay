//go:build e2e

package e2e

import (
	"bytes"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// TestWebUI smoke-tests the embedded Web UI against modules pushed with the
// real buf CLI: directory, owner, module overview, files (+ raw), API docs and
// dependency graph pages, that a private module is indistinguishable from a
// missing one, and browser sign-in/sign-out for private module browsing.
func TestWebUI(t *testing.T) {
	const title = "E2E Registry"
	h := newHarnessWith(t, harnessOptions{env: []string{"PROTOBAY_WEBUI_TITLE=" + title}})

	acme := h.newProfile(t, "acme")
	acme.login(t, h.acmeToken)
	baseDir := h.copyTestdata(t, "base")
	acme.mustRun(t, baseDir, "push", "--create", "--create-visibility", "public")
	petDir := h.copyTestdata(t, "petapis")
	acme.mustRun(t, petDir, "dep", "update")
	res := acme.mustRun(t, petDir, "push", "--create", "--create-visibility", "public")
	petCommitID := pushedCommitID(t, h, res, "acme", "petapis")
	secretDir := h.copyTestdata(t, "secret")
	acme.mustRun(t, secretDir, "push", "--create")
	h.protobay(t, "org", "create", "platform", "--owner", "acme", "--description", "Platform team")

	get := func(t *testing.T, path string, wantStatus int, wantSubstrings ...string) httpResponse {
		t.Helper()
		resp := h.httpDo(t, http.MethodGet, path, "", "", nil)
		if resp.status != wantStatus {
			t.Fatalf("GET %s = %d, want %d:\n%s", path, resp.status, wantStatus, resp.body)
		}
		body := html.UnescapeString(string(resp.body))
		for _, want := range wantSubstrings {
			if !strings.Contains(body, want) {
				t.Fatalf("GET %s: body lacks %q:\n%s", path, want, body)
			}
		}
		return resp
	}

	t.Run("home", func(t *testing.T) {
		resp := get(t, "/", http.StatusOK, "<title>"+title+"</title>", h.host, "acme", "platform", "acme/petapis", "acme/base")
		if strings.Contains(string(resp.body), "secret") {
			t.Fatalf("home page lists the private module:\n%s", resp.body)
		}
		if strings.Contains(string(resp.body), `id="user-list"`) || strings.Contains(string(resp.body), `href="/other"`) {
			t.Fatalf("home page exposes user directory to anonymous visitor:\n%s", resp.body)
		}
		if got := resp.header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'self'") {
			t.Fatalf("Content-Security-Policy = %q", got)
		}
		// Every referenced static asset is served.
		for _, m := range regexp.MustCompile(`(?:href|src)="(/static/[^"]+)"`).FindAllStringSubmatch(string(resp.body), -1) {
			asset := h.httpDo(t, http.MethodGet, html.UnescapeString(m[1]), "", "", nil)
			if asset.status != http.StatusOK || len(asset.body) == 0 {
				t.Fatalf("GET %s = %d", m[1], asset.status)
			}
		}
	})

	t.Run("owner", func(t *testing.T) {
		resp := get(t, "/acme", http.StatusOK, "petapis", "base")
		if strings.Contains(string(resp.body), "secret") {
			t.Fatalf("owner page lists the private module:\n%s", resp.body)
		}
		get(t, "/platform", http.StatusOK, "Platform team", "acme", "owner")
	})

	t.Run("module_overview", func(t *testing.T) {
		get(t, "/acme/petapis", http.StatusOK,
			"Pet store APIs depending on acme/base.", // README.md
			h.host+"/acme/petapis",                   // buf.yaml dep snippet
			"pet.proto",
		)
	})

	t.Run("files", func(t *testing.T) {
		get(t, "/acme/petapis/files/main", http.StatusOK, "acme")
		get(t, "/acme/petapis/files/main/acme/pet/v1/pet.proto", http.StatusOK, "service PetStoreService {", "// Pet is an animal for sale.")
		raw := get(t, "/acme/petapis/files/"+petCommitID+"/acme/pet/v1/pet.proto?raw=1", http.StatusOK)
		if ct := raw.header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
			t.Fatalf("raw Content-Type = %q", ct)
		}
		if want := readFile(t, petDir, "acme/pet/v1/pet.proto"); string(raw.body) != want {
			t.Fatalf("raw file differs:\n got: %q\nwant: %q", raw.body, want)
		}
	})

	t.Run("docs", func(t *testing.T) {
		get(t, "/acme/petapis/docs/main", http.StatusOK,
			"acme.pet.v1", "PetStoreService", "GetPet", "GetPetRequest", "GetPetResponse",
			"Pet is an animal for sale.", // leading comment from SourceCodeInfo
			"pet_id", "create_time",
			"/acme/base/docs/", // dependency type links to its module docs
		)
	})

	t.Run("deps", func(t *testing.T) {
		get(t, "/acme/petapis/deps/main", http.StatusOK, "<svg", "acme/petapis", "acme/base", "1 direct")
	})

	t.Run("private_equals_missing", func(t *testing.T) {
		for _, suffix := range []string{"", "/files/main", "/docs/main", "/deps/main"} {
			private := get(t, "/acme/secret"+suffix, http.StatusNotFound)
			missing := get(t, "/acme/doesnotexist"+suffix, http.StatusNotFound)
			if !bytes.Equal(private.body, missing.body) {
				t.Fatalf("404 for private /acme/secret%s differs from missing module:\nprivate:\n%s\nmissing:\n%s", suffix, private.body, missing.body)
			}
		}
		resp := h.httpDo(t, http.MethodPost, "/", "", "application/x-www-form-urlencoded", []byte("x=1"))
		if resp.status != http.StatusMethodNotAllowed {
			t.Fatalf("POST / = %d, want 405", resp.status)
		}
	})

	t.Run("browser_sign_in", func(t *testing.T) {
		setPassword(t, h, "acme")
		owner := newWebBrowser(t, h)
		resp := owner.signIn(t, "/acme/secret", url.Values{"username": {"acme"}, "password": {devicePassword}})
		cookie := resp.setCookie(sessionCookie)
		for _, attr := range []string{"HttpOnly", "SameSite=Lax", "Path=/", "Secure"} {
			if !strings.Contains(cookie, attr) {
				t.Fatalf("session cookie %q lacks %s", cookie, attr)
			}
		}
		if strings.Contains(cookie, devicePassword) {
			t.Fatal("session cookie contains the password")
		}

		// The owner sees the private module in listings and on every tab.
		for _, p := range []string{"/", "/acme"} {
			owner.get(t, p, http.StatusOK, "acme/secret", `badge private`, "Signed in as", "acme")
		}
		owner.get(t, "/acme/secret", http.StatusOK, "acme/secret", `badge private`, "secret.proto")
		owner.get(t, "/acme/secret/docs/main", http.StatusOK, "acme.secret.v1", "Secret")
		owner.get(t, "/acme/secret/files/main/acme/secret/v1/secret.proto", http.StatusOK, "message Secret {")
		owner.get(t, "/acme/secret/commits", http.StatusOK, "acme")
		owner.get(t, "/acme/secret/labels", http.StatusOK, "main")
		owner.get(t, "/acme/secret/deps/main", http.StatusOK, "0 direct")
		raw := owner.get(t, "/acme/secret/files/main/acme/secret/v1/secret.proto?raw=1", http.StatusOK)
		if want := readFile(t, secretDir, "acme/secret/v1/secret.proto"); string(raw.body) != want {
			t.Fatalf("raw private file differs:\n got: %q\nwant: %q", raw.body, want)
		}
		if cc := raw.header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("raw private file Cache-Control = %q, want no-store", cc)
		}

		// A signed-in non-member (token sign-in) and an anonymous visitor
		// get the same 404 page as for a missing module, even with a stray
		// Authorization header.
		other := newWebBrowser(t, h)
		other.signIn(t, "/", url.Values{"token": {h.otherToken}})
		other.get(t, "/", http.StatusOK, "Signed in as", "other")
		for _, suffix := range []string{"", "/files/main", "/files/main/acme/secret/v1/secret.proto?raw=1", "/docs/main", "/deps/main", "/commits", "/labels"} {
			missing := get(t, "/acme/doesnotexist"+suffix, http.StatusNotFound)
			for name, b := range map[string]*webBrowser{"other": other, "anonymous": newWebBrowser(t, h)} {
				resp := b.getWithHeaders(t, "/acme/secret"+suffix, []string{"Authorization", "Bearer " + h.acmeToken}, http.StatusNotFound)
				if !bytes.Equal(resp.body, missing.body) {
					t.Fatalf("%s: 404 for /acme/secret%s differs from a missing module's", name, suffix)
				}
			}
		}
		if body := string(other.get(t, "/acme", http.StatusOK).body); strings.Contains(body, "acme/secret") {
			t.Fatalf("non-member sees the private module in the owner listing:\n%s", body)
		}

		// Cross-site and token-less sign-out are rejected; a valid one ends the session.
		csrf := owner.csrfToken(t, "/")
		owner.post(t, "/logout", url.Values{"csrf_token": {csrf}}, http.StatusForbidden, "Sec-Fetch-Site", "cross-site")
		owner.post(t, "/logout", url.Values{}, http.StatusForbidden)
		owner.get(t, "/acme/secret", http.StatusOK)
		resp = owner.post(t, "/logout", url.Values{"csrf_token": {csrf}}, http.StatusSeeOther, "Sec-Fetch-Site", "same-origin")
		if !strings.Contains(resp.setCookie(sessionCookie), "Max-Age=0") {
			t.Fatalf("sign-out does not clear the session cookie: %q", resp.header.Values("Set-Cookie"))
		}
		missing := get(t, "/acme/doesnotexist", http.StatusNotFound)
		if resp := owner.get(t, "/acme/secret", http.StatusNotFound); !bytes.Equal(resp.body, missing.body) {
			t.Fatal("404 after sign-out differs from a missing module's")
		}
		owner.get(t, "/", http.StatusOK, `href="/login"`)
	})
}

const sessionCookie = "protobay_session"

// webBrowser is a cookie-keeping HTTPS client that does not follow redirects.
type webBrowser struct {
	h      *harness
	client *http.Client
}

func newWebBrowser(t *testing.T, h *harness) *webBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &webBrowser{h: h, client: &http.Client{
		Transport:     h.httpClient.Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       h.httpClient.Timeout,
	}}
}

func (b *webBrowser) do(t *testing.T, req *http.Request, wantStatus int, headers []string) httpResponse {
	t.Helper()
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s = %d, want %d:\n%s", req.Method, req.URL.RequestURI(), resp.StatusCode, wantStatus, body)
	}
	return httpResponse{status: resp.StatusCode, header: resp.Header, body: body}
}

// get fetches path and checks the status and (HTML-unescaped) body substrings.
func (b *webBrowser) get(t *testing.T, path string, wantStatus int, want ...string) httpResponse {
	t.Helper()
	return b.getWithHeaders(t, path, nil, wantStatus, want...)
}

// getWithHeaders is get with extra request headers given as name/value pairs.
func (b *webBrowser) getWithHeaders(t *testing.T, path string, headers []string, wantStatus int, want ...string) httpResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, b.h.baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := b.do(t, req, wantStatus, headers)
	body := html.UnescapeString(string(resp.body))
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Fatalf("GET %s: body lacks %q:\n%s", path, s, body)
		}
	}
	return resp
}

func (b *webBrowser) post(t *testing.T, path string, form url.Values, wantStatus int, headers ...string) httpResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.h.baseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(t, req, wantStatus, headers)
}

var csrfTokenField = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// csrfToken returns the first CSRF token on the page at path.
func (b *webBrowser) csrfToken(t *testing.T, path string) string {
	t.Helper()
	m := csrfTokenField.FindSubmatch(b.get(t, path, http.StatusOK).body)
	if m == nil {
		t.Fatalf("GET %s: no csrf_token field", path)
	}
	return string(m[1])
}

// signIn submits the /login form with fields and expects a redirect to next.
func (b *webBrowser) signIn(t *testing.T, next string, fields url.Values) httpResponse {
	t.Helper()
	fields.Set("csrf_token", b.csrfToken(t, "/login"))
	fields.Set("next", next)
	resp := b.post(t, "/login", fields, http.StatusSeeOther, "Sec-Fetch-Site", "same-origin")
	if loc := resp.header.Get("Location"); loc != next {
		t.Fatalf("sign-in Location = %q, want %q", loc, next)
	}
	return resp
}

// setCookie returns the Set-Cookie header for the named cookie.
func (r httpResponse) setCookie(name string) string {
	for _, v := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(v, name+"=") {
			return v
		}
	}
	return ""
}
