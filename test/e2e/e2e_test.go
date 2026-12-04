//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"gopkg.in/yaml.v3"

	"github.com/TabbyML/protobay/internal/digest"
)

// pinnedBufVersion is the buf CLI version this suite is verified against.
// Keep in sync with BUF_VERSION in the Makefile.
const pinnedBufVersion = "1.75.0"

// TestBufCLI drives the real buf CLI through every T008 scenario against one
// protobay server. Subtests run in order and build on each other's state.
func TestBufCLI(t *testing.T) {
	h := newHarness(t)

	owner := h.newProfile(t, "acme")
	versionOut := strings.TrimSpace(owner.mustRun(t, owner.home, "--version").stdout)
	t.Logf("buf --version: %s (pinned %s); registry host %s", versionOut, pinnedBufVersion, h.host)
	if versionOut != pinnedBufVersion {
		t.Logf("WARNING: buf %s differs from pinned version %s", versionOut, pinnedBufVersion)
	}

	other := h.newProfile(t, "other")
	admin := h.newProfile(t, "admin")

	var (
		baseDir      string
		baseCommitID string
		petDir       string
	)

	t.Run("01_login_whoami", func(t *testing.T) {
		owner.login(t, h.acmeToken)
		res := owner.mustRun(t, owner.home, "registry", "whoami", h.host)
		if !strings.Contains(res.stdout, "acme") {
			t.Fatalf("whoami output does not mention acme: %s", res)
		}
		// buf stores the port-qualified host as the netrc machine name.
		netrc := readFile(t, owner.home, ".netrc")
		if !strings.Contains(netrc, "machine "+h.host+"\n") || !strings.Contains(netrc, "login acme\n") {
			t.Fatalf("netrc in isolated HOME lacks machine %s / login acme:\n%s", h.host, netrc)
		}
		other.login(t, h.otherToken)
		admin.login(t, h.adminToken)
		res = admin.mustRun(t, admin.home, "registry", "whoami", h.host)
		if !strings.Contains(res.stdout, "admin") {
			t.Fatalf("admin whoami output does not mention admin: %s", res)
		}

		bad := h.newProfile(t, "bad-token")
		res = bad.run(t, bad.home, "protobay_not_a_real_token\n", "registry", "login", h.host, "--token-stdin")
		if res.err == nil || !strings.Contains(res.stderr, "invalid token") {
			t.Fatalf("login with an unknown token must fail: %s", res)
		}
	})

	t.Run("02_push_create_base", func(t *testing.T) {
		baseDir = h.copyTestdata(t, "base")
		res := owner.mustRun(t, baseDir, "push", "--create", "--create-visibility", "public")
		baseCommitID = pushedCommitID(t, h, res, "acme", "base")

		mainCommit := h.getCommit(t, h.acmeToken, nameRef("acme", "base", labelChild("main")))
		if mainCommit.GetId() != baseCommitID {
			t.Fatalf("main label points to %s, push reported %s", mainCommit.GetId(), baseCommitID)
		}
		files := h.downloadFiles(t, h.acmeToken, nameRef("acme", "base", nil))
		for _, path := range []string{"LICENSE", "README.md", "acme/base/v1/money.proto"} {
			got, ok := files[path]
			if !ok {
				t.Fatalf("downloaded files %v missing %s", sortedKeys(files), path)
			}
			if want := readFile(t, baseDir, path); got != want {
				t.Fatalf("%s differs from pushed content:\n got: %q\nwant: %q", path, got, want)
			}
		}
	})

	t.Run("03_dep_update_and_push_petapis", func(t *testing.T) {
		petDir = h.copyTestdata(t, "petapis")
		owner.mustRun(t, petDir, "dep", "update")
		dep := lockDep(t, petDir, h.host+"/acme/base")

		if dep.Commit != baseCommitID {
			t.Fatalf("buf.lock commit = %s, want %s", dep.Commit, baseCommitID)
		}
		serverCommit := h.getCommit(t, h.acmeToken, &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Id{Id: baseCommitID}})
		if serverCommit.GetDigest().GetType() != modulev1.DigestType_DIGEST_TYPE_B5 {
			t.Fatalf("server digest type = %v, want B5", serverCommit.GetDigest().GetType())
		}
		wantDigest := digest.String(digest.TypeB5, serverCommit.GetDigest().GetValue())
		if dep.Digest != wantDigest {
			t.Fatalf("buf.lock digest = %s, server B5 digest = %s", dep.Digest, wantDigest)
		}
		if !strings.HasPrefix(dep.Digest, "b5:") {
			t.Fatalf("buf.lock digest %q is not a b5 digest", dep.Digest)
		}

		owner.mustRun(t, petDir, "build")
		res := owner.mustRun(t, petDir, "push", "--create", "--create-visibility", "public")
		petCommitID := pushedCommitID(t, h, res, "acme", "petapis")

		graph := h.getGraph(t, h.acmeToken, &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Id{Id: petCommitID}})
		assertEdge(t, graph, petCommitID, baseCommitID)
	})

	t.Run("04_export_byte_for_byte", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out")
		owner.mustRun(t, t.TempDir(), "export", h.host+"/acme/petapis", "-o", out)
		got := treeFiles(t, out)
		want := map[string]string{
			"acme/pet/v1/pet.proto":    readFile(t, petDir, "acme/pet/v1/pet.proto"),
			"acme/base/v1/money.proto": readFile(t, baseDir, "acme/base/v1/money.proto"),
		}
		if strings.Join(sortedKeys(got), ",") != strings.Join(sortedKeys(want), ",") {
			t.Fatalf("exported files = %v, want %v", sortedKeys(got), sortedKeys(want))
		}
		for path, content := range want {
			if got[path] != content {
				t.Fatalf("exported %s differs:\n got: %q\nwant: %q", path, got[path], content)
			}
		}
	})

	t.Run("05_build_remote_module", func(t *testing.T) {
		// A fresh anonymous profile has an empty cache, so this exercises
		// Graph + Download + local B5 digest verification end to end.
		fresh := h.newProfile(t, "fresh-anon")
		image := filepath.Join(t.TempDir(), "image.binpb")
		fresh.mustRun(t, t.TempDir(), "build", h.host+"/acme/petapis", "-o", image)
		if info, err := os.Stat(image); err != nil || info.Size() == 0 {
			t.Fatalf("image not written: %v", err)
		}
	})

	t.Run("06_breaking_against_registry", func(t *testing.T) {
		owner.mustRun(t, petDir, "breaking", "--against", h.host+"/acme/petapis")
		owner.mustRun(t, petDir, "breaking", "--against-registry")

		petPath := filepath.Join(petDir, "acme/pet/v1/pet.proto")
		original := readFile(t, petDir, "acme/pet/v1/pet.proto")
		changed := strings.Replace(original, "  string name = 2;\n", "", 1)
		if changed == original {
			t.Fatal("fixture edit did not remove the name field")
		}
		if err := os.WriteFile(petPath, []byte(changed), 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.WriteFile(petPath, []byte(original), 0o644)

		res := owner.mustFail(t, petDir, "breaking", "--against", h.host+"/acme/petapis")
		if !strings.Contains(res.stdout, `field "2" with name "name" on message "Pet" was deleted`) {
			t.Fatalf("breaking output does not mention the deleted field: %s", res)
		}
		owner.mustFail(t, petDir, "breaking", "--against-registry")
	})

	t.Run("07_workspace_push", func(t *testing.T) {
		wsDir := h.copyTestdata(t, "workspace")
		res := owner.mustRun(t, wsDir, "push", "--create", "--create-visibility", "public")
		typesCommitID := pushedCommitID(t, h, res, "acme", "wstypes")
		apiCommitID := pushedCommitID(t, h, res, "acme", "wsapi")

		graph := h.getGraph(t, h.acmeToken, nameRef("acme", "wsapi", nil))
		assertEdge(t, graph, apiCommitID, typesCommitID)

		fresh := h.newProfile(t, "fresh-ws")
		fresh.mustRun(t, t.TempDir(), "build", h.host+"/acme/wsapi")
	})

	t.Run("08_identical_push_same_commit", func(t *testing.T) {
		res := owner.mustRun(t, baseDir, "push")
		if got := pushedCommitID(t, h, res, "acme", "base"); got != baseCommitID {
			t.Fatalf("re-push produced commit %s, want existing %s", got, baseCommitID)
		}
		list := owner.mustRun(t, baseDir, "registry", "module", "commit", "list", h.host+"/acme/base", "--format", "json")
		ids := commitListIDs(t, list)
		if len(ids) != 1 || ids[0] != baseCommitID {
			t.Fatalf("commit list = %v, want only %s", ids, baseCommitID)
		}
	})

	t.Run("09_labels", func(t *testing.T) {
		moneyPath := "acme/base/v1/money.proto"
		updated := strings.Replace(readFile(t, baseDir, moneyPath), "  int64 units = 2;\n", "  int64 units = 2;\n  int32 nanos = 3;\n", 1)
		writeFile(t, baseDir, moneyPath, updated)

		res := owner.mustRun(t, baseDir, "push", "--label", "v1")
		v1CommitID := pushedCommitID(t, h, res, "acme", "base")
		if v1CommitID == baseCommitID {
			t.Fatalf("changed content reused commit %s", v1CommitID)
		}
		if got := h.getCommit(t, h.acmeToken, nameRef("acme", "base", labelChild("v1"))).GetId(); got != v1CommitID {
			t.Fatalf("label v1 -> %s, want %s", got, v1CommitID)
		}
		if got := h.getCommit(t, h.acmeToken, nameRef("acme", "base", labelChild("main"))).GetId(); got != baseCommitID {
			t.Fatalf("explicit --label push moved main to %s, want %s", got, baseCommitID)
		}

		consumerDir := h.copyTestdata(t, "labelconsumer")
		owner.mustRun(t, consumerDir, "dep", "update")
		dep := lockDep(t, consumerDir, h.host+"/acme/base")
		if dep.Commit != v1CommitID {
			t.Fatalf("buf.lock pinned to :v1 resolved %s, want %s", dep.Commit, v1CommitID)
		}
		owner.mustRun(t, consumerDir, "build")

		// A plain push of the same content reuses the commit and advances main.
		res = owner.mustRun(t, baseDir, "push")
		if got := pushedCommitID(t, h, res, "acme", "base"); got != v1CommitID {
			t.Fatalf("push without label produced %s, want %s", got, v1CommitID)
		}
		if got := h.getCommit(t, h.acmeToken, nameRef("acme", "base", labelChild("main"))).GetId(); got != v1CommitID {
			t.Fatalf("main -> %s after plain push, want %s", got, v1CommitID)
		}
	})

	t.Run("10_private_module_access", func(t *testing.T) {
		secretDir := h.copyTestdata(t, "secret")
		res := owner.mustRun(t, secretDir, "push", "--create")
		pushedCommitID(t, h, res, "acme", "secret")
		ref := h.host + "/acme/secret"

		anon := h.newProfile(t, "anon")
		res = anon.mustFail(t, t.TempDir(), "export", ref, "-o", filepath.Join(t.TempDir(), "out"))
		if !strings.Contains(res.stderr, "not found") {
			t.Fatalf("anonymous export should fail with not found: %s", res)
		}
		missingRes := anon.mustFail(t, t.TempDir(), "export", h.host+"/acme/does-not-exist", "-o", filepath.Join(t.TempDir(), "out"))
		if got, want := strings.ReplaceAll(res.stderr, "secret", "<mod>"), strings.ReplaceAll(missingRes.stderr, "does-not-exist", "<mod>"); got != want {
			t.Fatalf("anonymous export stderr differs between private and nonexistent module:\nprivate: %q\nmissing: %q", res.stderr, missingRes.stderr)
		}

		res = other.mustFail(t, t.TempDir(), "export", ref, "-o", filepath.Join(t.TempDir(), "out"))
		if !strings.Contains(res.stderr, "not found") {
			t.Fatalf("non-owner export should fail with not found: %s", res)
		}

		for _, p := range []*bufProfile{owner, admin} {
			out := filepath.Join(t.TempDir(), "out")
			p.mustRun(t, t.TempDir(), "export", ref, "-o", out)
			if got, want := readFile(t, out, "acme/secret/v1/secret.proto"), readFile(t, secretDir, "acme/secret/v1/secret.proto"); got != want {
				t.Fatalf("[%s] exported secret.proto differs", p.name)
			}
		}

		// A non-owner cannot push to acme's module either (buf push probes
		// GetModules first and sees not_found on private modules).
		writeFile(t, secretDir, "acme/secret/v1/secret.proto", readFile(t, secretDir, "acme/secret/v1/secret.proto")+"\nmessage Extra {}\n")
		res = other.mustFail(t, secretDir, "push")
		if !strings.Contains(res.stderr, "not_found") {
			t.Fatalf("non-owner push should fail with not_found: %s", res)
		}
	})

	t.Run("11_upload_validation", func(t *testing.T) {
		invalidDir := h.copyTestdata(t, "invalid")
		res := owner.mustFail(t, invalidDir, "push", "--create")
		if !strings.Contains(res.stderr, "UndefinedType") {
			t.Fatalf("buf push should report the unresolved type: %s", res)
		}

		// buf compiles before uploading, so also confirm the server rejects
		// the same files on its own (validate_on_upload=true).
		ctx := context.Background()
		modules := modulev1connect.NewModuleServiceClient(h.httpClient, h.baseURL, bearer(h.acmeToken))
		_, err := modules.CreateModules(ctx, connect.NewRequest(&modulev1.CreateModulesRequest{
			Values: []*modulev1.CreateModulesRequest_Value{{
				OwnerRef:   &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
				Name:       "invalid",
				Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE,
			}},
		}))
		if err != nil {
			t.Fatalf("CreateModules: %v", err)
		}
		upload := modulev1connect.NewUploadServiceClient(h.httpClient, h.baseURL, bearer(h.acmeToken))
		_, err = upload.Upload(ctx, connect.NewRequest(&modulev1.UploadRequest{
			Contents: []*modulev1.UploadRequest_Content{{
				ModuleRef: &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "acme", Module: "invalid"}}},
				Files: []*modulev1.File{{
					Path:    "acme/invalid/v1/invalid.proto",
					Content: []byte(readFile(t, invalidDir, "acme/invalid/v1/invalid.proto")),
				}},
			}},
		}))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("server upload of invalid proto: err=%v, want InvalidArgument", err)
		}
	})
}

// pushedCommitID extracts the commit id that `buf push` printed for
// <host>/<owner>/<module>.
func pushedCommitID(t *testing.T, h *harness, res bufResult, owner, module string) string {
	t.Helper()
	re := regexp.MustCompile(regexp.QuoteMeta(h.host+"/"+owner+"/"+module) + `:([0-9a-f]{32})\b`)
	m := re.FindStringSubmatch(res.stdout)
	if m == nil {
		t.Fatalf("no commit for %s/%s in push output: %s", owner, module, res)
	}
	return m[1]
}

// lockDependency is one entry of a v2 buf.lock.
type lockDependency struct {
	Name   string `yaml:"name"`
	Commit string `yaml:"commit"`
	Digest string `yaml:"digest"`
}

// lockDep returns the buf.lock entry named name in dir.
func lockDep(t *testing.T, dir, name string) lockDependency {
	t.Helper()
	raw := readFile(t, dir, "buf.lock")
	var lock struct {
		Version string           `yaml:"version"`
		Deps    []lockDependency `yaml:"deps"`
	}
	if err := yaml.Unmarshal([]byte(raw), &lock); err != nil {
		t.Fatalf("parse buf.lock: %v\n%s", err, raw)
	}
	t.Logf("buf.lock:\n%s", raw)
	for _, dep := range lock.Deps {
		if dep.Name == name {
			return dep
		}
	}
	t.Fatalf("buf.lock has no dep %s:\n%s", name, raw)
	return lockDependency{}
}

// commitListIDs parses `buf registry module commit list --format json`.
func commitListIDs(t *testing.T, res bufResult) []string {
	t.Helper()
	var out struct {
		Commits []struct {
			Commit string `json:"commit"`
		} `json:"commits"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("parse commit list json: %v\n%s", err, res)
	}
	var ids []string
	for _, c := range out.Commits {
		ids = append(ids, c.Commit)
	}
	return ids
}

func nameRef(owner, module string, child *modulev1.ResourceRef_Name) *modulev1.ResourceRef {
	name := &modulev1.ResourceRef_Name{Owner: owner, Module: module}
	if child != nil {
		name.Child = child.Child
	}
	return &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Name_{Name: name}}
}

func labelChild(label string) *modulev1.ResourceRef_Name {
	return &modulev1.ResourceRef_Name{Child: &modulev1.ResourceRef_Name_LabelName{LabelName: label}}
}

// getCommit resolves ref through CommitService.GetCommits.
func (h *harness) getCommit(t *testing.T, token string, ref *modulev1.ResourceRef) *modulev1.Commit {
	t.Helper()
	client := modulev1connect.NewCommitServiceClient(h.httpClient, h.baseURL, bearer(token))
	resp, err := client.GetCommits(context.Background(), connect.NewRequest(&modulev1.GetCommitsRequest{
		ResourceRefs: []*modulev1.ResourceRef{ref},
	}))
	if err != nil {
		t.Fatalf("GetCommits(%v): %v", ref, err)
	}
	if len(resp.Msg.GetCommits()) != 1 {
		t.Fatalf("GetCommits returned %d commits", len(resp.Msg.GetCommits()))
	}
	return resp.Msg.GetCommits()[0]
}

// getGraph calls GraphService.GetGraph for ref.
func (h *harness) getGraph(t *testing.T, token string, ref *modulev1.ResourceRef) *modulev1.Graph {
	t.Helper()
	client := modulev1connect.NewGraphServiceClient(h.httpClient, h.baseURL, bearer(token))
	resp, err := client.GetGraph(context.Background(), connect.NewRequest(&modulev1.GetGraphRequest{
		ResourceRefs: []*modulev1.ResourceRef{ref},
	}))
	if err != nil {
		t.Fatalf("GetGraph(%v): %v", ref, err)
	}
	return resp.Msg.GetGraph()
}

// downloadFiles returns path -> content for the commit ref resolves to.
func (h *harness) downloadFiles(t *testing.T, token string, ref *modulev1.ResourceRef) map[string]string {
	t.Helper()
	client := modulev1connect.NewDownloadServiceClient(h.httpClient, h.baseURL, bearer(token))
	resp, err := client.Download(context.Background(), connect.NewRequest(&modulev1.DownloadRequest{
		Values: []*modulev1.DownloadRequest_Value{{ResourceRef: ref}},
	}))
	if err != nil {
		t.Fatalf("Download(%v): %v", ref, err)
	}
	files := map[string]string{}
	for _, content := range resp.Msg.GetContents() {
		for _, f := range content.GetFiles() {
			files[f.GetPath()] = string(f.GetContent())
		}
	}
	return files
}

func assertEdge(t *testing.T, graph *modulev1.Graph, from, to string) {
	t.Helper()
	for _, e := range graph.GetEdges() {
		if e.GetFromNode().GetCommitId() == from && e.GetToNode().GetCommitId() == to {
			return
		}
	}
	t.Fatalf("graph has no edge %s -> %s: %v", from, to, graph)
}

// treeFiles returns relative path -> content for every file under dir.
func treeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return files
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
