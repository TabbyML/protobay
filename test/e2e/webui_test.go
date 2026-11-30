//go:build e2e

package e2e

import (
	"bytes"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// TestWebUI smoke-tests the embedded Web UI against modules pushed with the
// real buf CLI: directory, owner, module overview, files (+ raw), API docs and
// dependency graph pages, and that a private module is indistinguishable from
// a missing one.
func TestWebUI(t *testing.T) {
	const title = "E2E Registry"
	h := newHarnessWith(t, harnessOptions{env: []string{"PBSR_WEBUI_TITLE=" + title}})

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
	h.pbsr(t, "org", "create", "platform", "--owner", "acme", "--description", "Platform team")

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
		resp := get(t, "/", http.StatusOK, "<title>"+title+"</title>", h.host, "acme", "other", "platform", "acme/petapis", "acme/base")
		if strings.Contains(string(resp.body), "secret") {
			t.Fatalf("home page lists the private module:\n%s", resp.body)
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
}
