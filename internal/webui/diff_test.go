package webui

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/registry"
)

// ---- Unified diff engine unit tests ----

func TestGenerateUnifiedDiffAddedFile(t *testing.T) {
	head := []byte("syntax = \"proto3\";\npackage acme.v1;\nmessage Foo {}\n")
	hunks, adds, dels := GenerateUnifiedDiff(nil, head, diffContextLines)
	if adds != 3 || dels != 0 {
		t.Fatalf("adds=%d dels=%d, want 3/0", adds, dels)
	}
	if len(hunks) != 1 {
		t.Fatalf("hunks=%d, want 1", len(hunks))
	}
	h := hunks[0]
	if h.Header != "@@ -0,0 +1,3 @@" {
		t.Errorf("header = %q, want @@ -0,0 +1,3 @@", h.Header)
	}
	if len(h.Lines) != 3 {
		t.Fatalf("lines=%d, want 3", len(h.Lines))
	}
	for i, l := range h.Lines {
		if l.Kind != DiffLineAdd || l.OldLine != 0 || l.NewLine != i+1 {
			t.Errorf("line %d = %+v, want add OldLine=0 NewLine=%d", i, l, i+1)
		}
	}
}

func TestGenerateUnifiedDiffDeletedFile(t *testing.T) {
	base := []byte("line 1\nline 2\nline 3\n")
	hunks, adds, dels := GenerateUnifiedDiff(base, nil, diffContextLines)
	if adds != 0 || dels != 3 {
		t.Fatalf("adds=%d dels=%d, want 0/3", adds, dels)
	}
	if len(hunks) != 1 {
		t.Fatalf("hunks=%d, want 1", len(hunks))
	}
	h := hunks[0]
	if h.Header != "@@ -1,3 +0,0 @@" {
		t.Errorf("header = %q, want @@ -1,3 +0,0 @@", h.Header)
	}
	for i, l := range h.Lines {
		if l.Kind != DiffLineDel || l.OldLine != i+1 || l.NewLine != 0 {
			t.Errorf("line %d = %+v, want del OldLine=%d NewLine=0", i, l, i+1)
		}
	}
}

func TestGenerateUnifiedDiffModifiedSingleAndMultipleHunks(t *testing.T) {
	// Single middle edit in a 10-line file: 3 context lines before & after.
	baseLines := make([]string, 10)
	headLines := make([]string, 10)
	for i := range 10 {
		baseLines[i] = fmt.Sprintf("line %d", i+1)
		headLines[i] = baseLines[i]
	}
	headLines[4] = "line 5 modified"

	hunks, adds, dels := GenerateUnifiedDiff(
		[]byte(strings.Join(baseLines, "\n")+"\n"),
		[]byte(strings.Join(headLines, "\n")+"\n"),
		diffContextLines,
	)
	if adds != 1 || dels != 1 {
		t.Fatalf("adds=%d dels=%d, want 1/1", adds, dels)
	}
	if len(hunks) != 1 {
		t.Fatalf("hunks=%d, want 1", len(hunks))
	}
	if hunks[0].Header != "@@ -2,7 +2,7 @@" {
		t.Errorf("header = %q, want @@ -2,7 +2,7 @@", hunks[0].Header)
	}

	// Distant edits at lines 1 and 12 in a 12-line file produce two separate hunks.
	base12 := make([]string, 12)
	head12 := make([]string, 12)
	for i := range 12 {
		base12[i] = fmt.Sprintf("row %d", i+1)
		head12[i] = base12[i]
	}
	head12[0] = "row 1 updated"
	head12[11] = "row 12 updated"

	hunks2, adds2, dels2 := GenerateUnifiedDiff(
		[]byte(strings.Join(base12, "\n")+"\n"),
		[]byte(strings.Join(head12, "\n")+"\n"),
		diffContextLines,
	)
	if adds2 != 2 || dels2 != 2 {
		t.Fatalf("distant adds=%d dels=%d, want 2/2", adds2, dels2)
	}
	if len(hunks2) != 2 {
		t.Fatalf("distant hunks=%d, want 2: %+v", len(hunks2), hunks2)
	}
	if hunks2[0].Header != "@@ -1,4 +1,4 @@" {
		t.Errorf("hunk 0 header = %q, want @@ -1,4 +1,4 @@", hunks2[0].Header)
	}
	if hunks2[1].Header != "@@ -9,4 +9,4 @@" {
		t.Errorf("hunk 1 header = %q, want @@ -9,4 +9,4 @@", hunks2[1].Header)
	}
}

func TestDiffLinesMyersReconstructsHead(t *testing.T) {
	cases := []struct {
		name string
		a, b []string
	}{
		{"identical", []string{"a", "b", "c"}, []string{"a", "b", "c"}},
		{"insert_top", []string{"b", "c"}, []string{"a", "b", "c"}},
		{"delete_bottom", []string{"a", "b", "c"}, []string{"a", "b"}},
		{"replace_all", []string{"a", "b"}, []string{"x", "y", "z"}},
		{"repeated_lines", []string{"x", "a", "x", "b", "x"}, []string{"x", "b", "x", "a", "x"}},
		{"interleaved", []string{"1", "2", "3", "4", "5", "6"}, []string{"1", "a", "3", "4", "b", "c", "6"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops := diffLinesMyers(tc.a, tc.b)
			var gotOld, gotNew []string
			oldLine, newLine := 0, 0
			for _, op := range ops {
				switch op.Kind {
				case DiffLineContext:
					oldLine++
					newLine++
					if op.OldLine != oldLine || op.NewLine != newLine {
						t.Fatalf("context line numbers got (%d,%d), want (%d,%d)", op.OldLine, op.NewLine, oldLine, newLine)
					}
					gotOld = append(gotOld, op.Text)
					gotNew = append(gotNew, op.Text)
				case DiffLineDel:
					oldLine++
					if op.OldLine != oldLine || op.NewLine != 0 {
						t.Fatalf("del line numbers got (%d,%d), want (%d,0)", op.OldLine, op.NewLine, oldLine)
					}
					gotOld = append(gotOld, op.Text)
				case DiffLineAdd:
					newLine++
					if op.OldLine != 0 || op.NewLine != newLine {
						t.Fatalf("add line numbers got (%d,%d), want (0,%d)", op.OldLine, op.NewLine, newLine)
					}
					gotNew = append(gotNew, op.Text)
				}
			}
			if !slices.Equal(gotOld, tc.a) {
				t.Errorf("reconstructed base = %v, want %v", gotOld, tc.a)
			}
			if !slices.Equal(gotNew, tc.b) {
				t.Errorf("reconstructed head = %v, want %v", gotNew, tc.b)
			}
		})
	}
}

func TestGenerateUnifiedDiffBoundedEditStepsFallback(t *testing.T) {
	// Exceed diffMaxEditSteps with completely disjoint lines to verify bounded fallback.
	n := diffMaxEditSteps + 50
	var baseBuf, headBuf bytes.Buffer
	for i := range n {
		fmt.Fprintf(&baseBuf, "old-%d\n", i)
		fmt.Fprintf(&headBuf, "new-%d\n", i)
	}
	hunks, adds, dels := GenerateUnifiedDiff(baseBuf.Bytes(), headBuf.Bytes(), diffContextLines)
	if adds != n || dels != n {
		t.Fatalf("adds=%d dels=%d, want %d/%d", adds, dels, n, n)
	}
	if len(hunks) != 1 || hunks[0].Header != fmt.Sprintf("@@ -1,%d +1,%d @@", n, n) {
		t.Fatalf("unexpected fallback hunks: len=%d header=%q", len(hunks), hunks[0].Header)
	}
}

func TestComputeCommitDiffClassificationAndDigestSkip(t *testing.T) {
	baseFiles := []DiffFileInput{
		{Path: "unchanged.proto", Digest: []byte("same-digest"), SizeBytes: 20},
		{Path: "modified.proto", Digest: []byte("mod-v1"), SizeBytes: 12},
		{Path: "removed.proto", Digest: []byte("rem-v1"), SizeBytes: 10},
	}
	headFiles := []DiffFileInput{
		{Path: "unchanged.proto", Digest: []byte("same-digest"), SizeBytes: 20},
		{Path: "modified.proto", Digest: []byte("mod-v2"), SizeBytes: 18},
		{Path: "added.proto", Digest: []byte("add-v2"), SizeBytes: 14},
	}

	var readBasePaths, readHeadPaths []string
	diff, err := ComputeCommitDiff(
		baseFiles, headFiles, diffMaxFiles, diffMaxFileBytes,
		func(paths []string) (map[string][]byte, error) {
			readBasePaths = append(readBasePaths, paths...)
			return map[string][]byte{
				"modified.proto": []byte("a\nb\n"),
				"removed.proto":  []byte("gone\n"),
			}, nil
		},
		func(paths []string) (map[string][]byte, error) {
			readHeadPaths = append(readHeadPaths, paths...)
			return map[string][]byte{
				"modified.proto": []byte("a\nb-changed\nc\n"),
				"added.proto":    []byte("brand new\n"),
			}, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if diff.UnchangedCount != 1 {
		t.Errorf("UnchangedCount = %d, want 1", diff.UnchangedCount)
	}
	if diff.FilesChanged != 3 || len(diff.Files) != 3 {
		t.Fatalf("FilesChanged=%d len=%d, want 3/3", diff.FilesChanged, len(diff.Files))
	}
	if slices.Contains(readBasePaths, "unchanged.proto") || slices.Contains(readHeadPaths, "unchanged.proto") {
		t.Errorf("unchanged.proto blob should never be read (base=%v head=%v)", readBasePaths, readHeadPaths)
	}

	// Files are sorted alphabetically by path: added.proto, modified.proto, removed.proto.
	wantStatuses := []struct {
		path   string
		status FileDiffStatus
		adds   int
		dels   int
	}{
		{"added.proto", FileDiffAdded, 1, 0},
		{"modified.proto", FileDiffModified, 2, 1},
		{"removed.proto", FileDiffRemoved, 0, 1},
	}
	for i, w := range wantStatuses {
		got := diff.Files[i]
		if got.Path != w.path || got.Status != w.status || got.Additions != w.adds || got.Deletions != w.dels {
			t.Errorf("file[%d] = (%q, %s, +%d/-%d), want (%q, %s, +%d/-%d)",
				i, got.Path, got.Status, got.Additions, got.Deletions, w.path, w.status, w.adds, w.dels)
		}
	}
	if diff.TotalAdditions != 3 || diff.TotalDeletions != 2 {
		t.Errorf("totals = +%d/-%d, want +3/-2", diff.TotalAdditions, diff.TotalDeletions)
	}
}

func TestComputeCommitDiffBinaryAndCaps(t *testing.T) {
	// Binary (NUL byte & invalid UTF-8) and per-file byte cap (metadata & content).
	var readPaths []string
	baseFiles := []DiffFileInput{
		{Path: "big-meta.proto", Digest: []byte("b1"), SizeBytes: 1024},
		{Path: "big-content.proto", Digest: []byte("c1"), Content: bytes.Repeat([]byte("a"), 600)},
		{Path: "nul.bin", Digest: []byte("n1"), Content: []byte("hello\x00world")},
		{Path: "badutf8.bin", Digest: []byte("u1"), Content: []byte{0xff, 0xfe, 0xfd}},
		{Path: "normal.proto", Digest: []byte("ok1"), Content: []byte("x\n")},
	}
	headFiles := []DiffFileInput{
		{Path: "big-meta.proto", Digest: []byte("b2"), SizeBytes: 2048},
		{Path: "big-content.proto", Digest: []byte("c2"), Content: bytes.Repeat([]byte("b"), 600)},
		{Path: "nul.bin", Digest: []byte("n2"), Content: []byte("changed\x00bin")},
		{Path: "badutf8.bin", Digest: []byte("u2"), Content: []byte("valid now")},
		{Path: "normal.proto", Digest: []byte("ok2"), Content: []byte("y\n")},
	}
	diff, err := ComputeCommitDiff(
		baseFiles, headFiles, 10, 512,
		func(paths []string) (map[string][]byte, error) {
			readPaths = append(readPaths, paths...)
			return map[string][]byte{}, nil
		},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(readPaths, "big-meta.proto") {
		t.Errorf("oversized file should be skipped before blob read: %v", readPaths)
	}
	byPath := map[string]FileDiff{}
	for _, f := range diff.Files {
		byPath[f.Path] = f
	}
	if !byPath["big-meta.proto"].TooLarge || len(byPath["big-meta.proto"].Hunks) != 0 {
		t.Errorf("big-meta.proto = %+v, want TooLarge with no hunks", byPath["big-meta.proto"])
	}
	if !byPath["big-content.proto"].TooLarge || len(byPath["big-content.proto"].Hunks) != 0 {
		t.Errorf("big-content.proto = %+v, want TooLarge with no hunks", byPath["big-content.proto"])
	}
	if !byPath["nul.bin"].Binary || !strings.Contains(byPath["nul.bin"].Notice, "Binary") {
		t.Errorf("nul.bin = %+v, want Binary notice", byPath["nul.bin"])
	}
	if !byPath["badutf8.bin"].Binary {
		t.Errorf("badutf8.bin = %+v, want Binary", byPath["badutf8.bin"])
	}
	if byPath["normal.proto"].Additions != 1 || byPath["normal.proto"].Deletions != 1 {
		t.Errorf("normal.proto = %+v, want +1/-1", byPath["normal.proto"])
	}

	// Max files truncation cap.
	var manyHead []DiffFileInput
	for i := range 5 {
		manyHead = append(manyHead, DiffFileInput{
			Path:    fmt.Sprintf("f%d.proto", i),
			Digest:  []byte{byte(i + 1)},
			Content: []byte("syntax = \"proto3\";\n"),
		})
	}
	trunc, err := ComputeCommitDiff(nil, manyHead, 3, diffMaxFileBytes, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !trunc.Truncated || trunc.OmittedFiles != 2 || trunc.FilesChanged != 5 || len(trunc.Files) != 3 {
		t.Fatalf("truncation = %+v, want Truncated=true OmittedFiles=2 FilesChanged=5 len=3", trunc)
	}
}

// ---- HTTP diff & compare tests ----

func uniquePrefix(a, b string) string {
	n := min(len(a), len(b))
	for i := diffMinShortPrefixLen; i <= n; i++ {
		if a[:i] != b[:i] {
			return a[:i]
		}
	}
	return a
}

func TestCompareByLabelCommitIDAndShortPrefix(t *testing.T) {
	env := newTestEnv(t)
	w1, w2 := env.weatherC1.ID, env.weatherC2.ID

	// Compare by label names (v1 -> main).
	byLabel := env.get(t, "/acme/weather/compare/v1...main")
	wantPage(t, byLabel, "/acme/weather/compare/v1...main", http.StatusOK,
		`id="diff-summary"`,
		"1 file changed",
		"+4", "-0",
		`href="/acme/weather/files/v1"`,
		`href="/acme/weather/files/main"`,
		shortID(w1), shortID(w2),
		"acme/weather/v1/weather.proto",
		`class="badge diff-badge-mod">modified`,
		`class="diff-hunk"`,
		`class="diff-add"`,
		"service AlertService {",
		"rpc WatchAlerts(GetForecastRequest) returns (stream Forecast);",
	)
	// Unchanged files (README.md, LICENSE) must be skipped.
	wantAbsent(t, byLabel, "/acme/weather/compare/v1...main", "README.md", "LICENSE")

	// Compare by full commit IDs.
	byID := env.get(t, "/acme/weather/compare/"+w1+"..."+w2)
	wantPage(t, byID, "/acme/weather/compare/w1...w2", http.StatusOK,
		"1 file changed",
		`href="/acme/weather/files/`+w1+`"`,
		`href="/acme/weather/files/`+w2+`"`,
		"service AlertService {",
	)

	// Compare by unique short commit prefixes.
	p1 := uniquePrefix(w1, w2)
	p2 := uniquePrefix(w2, w1)
	byPrefix := env.get(t, "/acme/weather/compare/"+p1+"..."+p2)
	wantPage(t, byPrefix, "/acme/weather/compare/prefix", http.StatusOK,
		"1 file changed",
		shortID(w1), shortID(w2),
		"service AlertService {",
	)

	// Ambiguous short commit prefix shared by both w1 and w2 must return 404.
	if len(p1) > diffMinShortPrefixLen {
		shared := w1[:diffMinShortPrefixLen]
		if strings.HasPrefix(w2, shared) {
			ambig := env.get(t, "/acme/weather/compare/"+shared+"...main")
			wantPage(t, ambig, "/acme/weather/compare/ambiguous", http.StatusNotFound, "Not found")
		}
	}

	// Compare identical commit -> empty diff notice.
	same := env.get(t, "/acme/weather/compare/main...main")
	wantPage(t, same, "/acme/weather/compare/main...main", http.StatusOK,
		"0 files changed",
		"No changes between these commits.",
	)

	// Compare form redirect (zero JS, strict CSP).
	browser := newBrowser(t, env.server.URL)
	redir := browser.get(t, "/acme/weather/compare?base=v1&head=main")
	if redir.status != http.StatusSeeOther || redir.header.Get("Location") != "/acme/weather/compare/v1...main" {
		t.Fatalf("compare redirect = %d Location=%q, want 303 /acme/weather/compare/v1...main", redir.status, redir.header.Get("Location"))
	}
	emptyRedir := browser.get(t, "/acme/weather/compare")
	if emptyRedir.status != http.StatusSeeOther || emptyRedir.header.Get("Location") != "/acme/weather/commits" {
		t.Fatalf("empty compare redirect = %d Location=%q, want 303 /acme/weather/commits", emptyRedir.status, emptyRedir.header.Get("Location"))
	}

	// Upload a 3rd commit that adds, modifies, and removes files to verify all statuses end-to-end.
	alice, err := env.meta.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	actx := auth.WithPrincipal(context.Background(), auth.Principal{UserID: alice.ID, Username: alice.Username})
	w3 := env.reg.Upload
	commits, err := w3(actx, registry.UploadInput{
		Contents: []registry.UploadContent{{
			Module: registry.ModuleRefInput{Owner: "acme", Module: "weather"},
			Labels: []registry.LabelRefInput{{Name: "main"}, {Name: "v3"}},
			Files: []digest.File{
				{Path: "acme/weather/v1/weather.proto", Content: []byte(weatherProtoV1)},
				{Path: "acme/weather/v1/extra.proto", Content: []byte("syntax = \"proto3\";\npackage acme.weather.v1;\nmessage Extra {}\n")},
				{Path: "README.md", Content: []byte(weatherReadme)},
				// LICENSE intentionally removed.
			},
		}},
		DepCommitIDs: []string{env.geoC.ID, env.unitsC.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = commits

	mixed := env.get(t, "/acme/weather/compare/"+w2+"...v3")
	wantPage(t, mixed, "/acme/weather/compare/w2...v3", http.StatusOK,
		"3 files changed",
		`class="badge diff-badge-add">added`,
		"acme/weather/v1/extra.proto",
		`class="badge diff-badge-mod">modified`,
		"acme/weather/v1/weather.proto",
		`class="badge diff-badge-del">removed`,
		"LICENSE",
		`class="diff-del"`,
		"service AlertService {",
	)
	wantAbsent(t, mixed, "/acme/weather/compare/w2...v3", "README.md")

	// Invalid compare specs and cross-module commit IDs return 404.
	for _, bad := range []string{
		"/acme/weather/compare/invalid",
		"/acme/weather/compare/v1..main",
		"/acme/weather/compare/...main",
		"/acme/weather/compare/v1...",
		"/acme/weather/compare/v1...main...v3",
		"/acme/weather/compare/nolabel...main",
		"/acme/weather/compare/v1...nolabel",
		"/acme/weather/compare/" + env.unitsC.ID + "...main",
	} {
		r := env.get(t, bad)
		wantPage(t, r, bad, http.StatusNotFound, "Not found")
	}
}

func TestCommitDiffInitialAndSubsequent(t *testing.T) {
	env := newTestEnv(t)
	w1, w2 := env.weatherC1.ID, env.weatherC2.ID

	// Initial commit diffs against empty tree: all 3 files added.
	initial := env.get(t, "/acme/weather/commits/"+w1+"/diff")
	wantPage(t, initial, "/acme/weather/commits/w1/diff", http.StatusOK,
		shortID(w1),
		"empty tree (initial commit)",
		"3 files changed",
		`class="badge diff-badge-add">added`,
		"LICENSE",
		"README.md",
		"acme/weather/v1/weather.proto",
		"@@ -0,0 &#43;1,",
		"service WeatherService {",
	)
	wantAbsent(t, initial, "/acme/weather/commits/w1/diff", "service AlertService")

	// Subsequent commit diffs automatically against its chronological predecessor (w1).
	subsequent := env.get(t, "/acme/weather/commits/"+w2+"/diff")
	wantPage(t, subsequent, "/acme/weather/commits/w2/diff", http.StatusOK,
		shortID(w1),
		shortID(w2),
		`href="/acme/weather/files/`+w1+`"`,
		`href="/acme/weather/files/`+w2+`"`,
		"1 file changed",
		"+4", "-0",
		"acme/weather/v1/weather.proto",
		"service AlertService {",
	)
	wantAbsent(t, subsequent, "/acme/weather/commits/w2/diff", "empty tree", "README.md", "LICENSE")

	// Cross-module commit ID returns 404.
	cross := env.get(t, "/acme/weather/commits/"+env.unitsC.ID+"/diff")
	wantPage(t, cross, "cross-module commit diff", http.StatusNotFound, "Not found")
}

func TestDiffNavigationLinksEscapingAndCSS(t *testing.T) {
	env := newTestEnv(t)
	w1, w2 := env.weatherC1.ID, env.weatherC2.ID

	commitsPage := env.get(t, "/acme/weather/commits")
	wantPage(t, commitsPage, "/acme/weather/commits", http.StatusOK,
		`href="/acme/weather/commits/`+w1+`/diff">Diff</a>`,
		`href="/acme/weather/commits/`+w2+`/diff">Diff</a>`,
		`action="/acme/weather/compare"`,
		`id="compare-form"`,
	)

	labelsPage := env.get(t, "/acme/weather/labels")
	wantPage(t, labelsPage, "/acme/weather/labels", http.StatusOK,
		`action="/acme/weather/compare"`,
		`id="compare-form"`,
		`href="/acme/weather/compare/v1...main"`,
		`href="/acme/weather/commits/`+w2+`/diff"`,
	)

	// XSS escaping in diff view (evil path & HTML in proto comments).
	xssC, err := env.reg.ResolveCommit(context.Background(), registry.ResourceRefInput{Owner: "acme", Module: "xss", Ref: "main"})
	if err != nil {
		t.Fatal(err)
	}
	xssDiff := env.get(t, "/acme/xss/commits/"+xssC.ID+"/diff")
	wantPage(t, xssDiff, "xss diff", http.StatusOK, "package evil;")
	wantAbsent(t, xssDiff, "xss diff", "<img src=x", `"><img`)
	if csp := xssDiff.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("diff CSP = %q", csp)
	}

	// Weather proto comments contain <script>alert("pwned")</script>; verify escaped in diff.
	w1Diff := env.get(t, "/acme/weather/commits/"+w1+"/diff")
	wantPage(t, w1Diff, "weather diff xss", http.StatusOK, `&lt;script&gt;alert(&#34;pwned&#34;)&lt;/script&gt;`)
	wantAbsent(t, w1Diff, "weather diff xss", `<script>alert`)

	// CSS includes diff theme classes.
	css := env.get(t, "/static/app.css")
	wantPage(t, css, "/static/app.css", http.StatusOK, ".diff-add", ".diff-del", ".diff-hunk", "--diff-add-bg", "--diff-del-bg", "--diff-hunk-bg")
}

func TestPrivateModuleDiffAuthz(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Create an outsider user ("eve") not in acme org, and set passwords for bob & eve.
	eve, err := auth.CreateUser(ctx, env.meta, "eve", false)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := env.meta.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	const otherPass = "another strong passphrase"
	if err := env.meta.SetUserPasswordHash(ctx, bob.ID, testPasswordHash(t, otherPass), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := env.meta.SetUserPasswordHash(ctx, eve.ID, testPasswordHash(t, otherPass), time.Now()); err != nil {
		t.Fatal(err)
	}

	// Label existing secret commit as v1 and upload a second commit on main.
	actx := auth.WithPrincipal(ctx, auth.Principal{UserID: alice.ID, Username: alice.Username})
	secretC1, err := env.reg.ResolveCommit(actx, registry.ResourceRefInput{Owner: "acme", Module: "secret", Ref: "main"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.reg.CreateOrUpdateLabels(actx, []registry.CreateOrUpdateLabelInput{{
		Label:    registry.ModuleLabelRefInput{Owner: "acme", Module: "secret", Label: "v1"},
		CommitID: secretC1.ID,
	}}); err != nil {
		t.Fatal(err)
	}
	secretProtoV2 := secretProto + "\nmessage LaunchCodes {\n  string code = 1;\n}\n"
	secretC2 := env.reg.Upload
	uploaded, err := secretC2(actx, registry.UploadInput{
		Contents: []registry.UploadContent{{
			Module: registry.ModuleRefInput{Owner: "acme", Module: "secret"},
			Files:  []digest.File{{Path: "acme/secret/v1/secret.proto", Content: []byte(secretProtoV2)}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s1, s2 := secretC1.ID, uploaded[0].ID

	secretPaths := []string{
		"/acme/secret/commits/" + s1 + "/diff",
		"/acme/secret/commits/" + s2 + "/diff",
		"/acme/secret/compare/v1...main",
		"/acme/secret/compare/" + s1 + "..." + s2,
		"/acme/secret/compare?base=v1&head=main",
	}

	// Anonymous (and ignored Bearer header) must get byte-identical 404 with zero leakage.
	missing := env.get(t, "/acme/nonexistent")
	for _, p := range secretPaths {
		for _, hdr := range [][]string{nil, {"Authorization", "Bearer " + env.adminTok}} {
			r := env.get(t, p, hdr...)
			if r.status != http.StatusNotFound {
				t.Fatalf("anon GET %s (hdr %v) = %d, want 404", p, hdr, r.status)
			}
			wantAbsent(t, r, p, "TOPSECRET", "Classified", "LaunchCodes", "secret.proto")
			if r.body != missing.body {
				t.Errorf("anon GET %s: 404 body differs from nonexistent module", p)
			}
		}
	}

	// Signed-in outsider (eve) must also get 404 with zero leakage.
	eveBrowser := newBrowser(t, env.server.URL)
	eveBrowser.signIn(t, "/", "username", "eve", "password", otherPass)
	for _, p := range secretPaths {
		r := eveBrowser.get(t, p)
		if r.status != http.StatusNotFound {
			t.Fatalf("eve GET %s = %d, want 404", p, r.status)
		}
		wantAbsent(t, r, p, "TOPSECRET", "Classified", "LaunchCodes", "secret.proto")
	}

	// Owner (alice), org member (bob), and admin are all allowed to read private diffs.
	aliceBrowser := newBrowser(t, env.server.URL)
	aliceBrowser.signIn(t, "/", "username", "alice", "password", alicePassword)
	bobBrowser := newBrowser(t, env.server.URL)
	bobBrowser.signIn(t, "/", "username", "bob", "password", otherPass)
	adminBrowser := newBrowser(t, env.server.URL)
	adminBrowser.signIn(t, "/", "token", testBootstrapToken)

	for _, who := range []struct {
		name string
		b    *browser
	}{
		{"owner-alice", aliceBrowser},
		{"member-bob", bobBrowser},
		{"admin", adminBrowser},
	} {
		t.Run(who.name, func(t *testing.T) {
			r1 := who.b.get(t, "/acme/secret/commits/"+s2+"/diff")
			wantPage(t, r1, "commit diff", http.StatusOK, "LaunchCodes", "acme/secret/v1/secret.proto")

			r2 := who.b.get(t, "/acme/secret/compare/v1...main")
			wantPage(t, r2, "compare labels", http.StatusOK, "LaunchCodes", "1 file changed")
		})
	}

	// With AllowAnonymousRead=false, anonymous diff requests redirect 303 to /login.
	privateReg := registry.New(env.meta, env.blobs, registry.Options{PublicHost: testHost, AllowAnonymousRead: false})
	srv := httptest.NewServer(env.newHandler(privateReg, Options{}))
	defer srv.Close()
	anon := newBrowser(t, srv.URL)
	for _, p := range []string{
		"/acme/weather/compare/v1...main",
		"/acme/weather/commits/" + env.weatherC2.ID + "/diff",
		"/acme/secret/compare/v1...main",
	} {
		r := anon.get(t, p)
		if r.status != http.StatusSeeOther || r.header.Get("Location") != "/login?next="+url.QueryEscape(p) {
			t.Fatalf("AllowAnonymousRead=false GET %s = %d Location=%q, want 303 login", p, r.status, r.header.Get("Location"))
		}
		wantAbsent(t, r, p, "WeatherService", "LaunchCodes")
	}
}
