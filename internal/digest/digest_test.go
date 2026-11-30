package digest

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"
)

var goldenFiles = []File{
	{Path: "acme/v1/a.proto", Content: []byte("syntax = \"proto3\";\n\npackage acme.v1;\n")},
	{Path: "LICENSE", Content: []byte("MIT\n")},
}

const (
	goldenFilesDigest = "shake256:eda9b1ca29aecaff4e8803c4e9540bddcb2d433dded31368a0e89155460e3789971196f567347172ec184e49c067de96c2aaa95d5ea2172630c126b98fbc6553"
	goldenB5NoDeps    = "b5:a7a8e96766f50ac7448a274d6342e0a8a811ac43184efdb011c3c299c468f8ced1b09f1b0444f19c9b05d43273846ad330c5ef0ef4cb91ca6920ddc8b5b3aa90"
	goldenB5OneZero   = "b5:8a024be53be3aaaa4e2c3dcbe665c8acbdc4fdb77ca9ec2591c63cdcb1b7210b9d171fe42fa6e94e582bbd973d461f90f1ac266c2366e55509959e7c29bf9ccb"
)

func TestGoldenVectors(t *testing.T) {
	t.Run("FilesDigest", func(t *testing.T) {
		got, err := FilesDigest(goldenFiles)
		if err != nil {
			t.Fatalf("FilesDigest() error = %v", err)
		}
		if len(got) != Size {
			t.Fatalf("len(FilesDigest) = %d, want %d", len(got), Size)
		}
		if gotStr := String(TypeB4, got); gotStr != goldenFilesDigest {
			t.Fatalf("FilesDigest = %s, want %s", gotStr, goldenFilesDigest)
		}
	})

	t.Run("B5NoDeps", func(t *testing.T) {
		got, err := B5(goldenFiles, nil)
		if err != nil {
			t.Fatalf("B5(no deps) error = %v", err)
		}
		if gotStr := String(TypeB5, got); gotStr != goldenB5NoDeps {
			t.Fatalf("B5(no deps) = %s, want %s", gotStr, goldenB5NoDeps)
		}

		// With no deps, B5 == Shake256([]byte(filesDigestString)).
		want := Shake256([]byte(goldenFilesDigest))
		if !bytes.Equal(got, want) {
			t.Fatalf("B5(no deps) = %x, want Shake256(filesDigestString) = %x", got, want)
		}

		// Empty non-nil slice matches nil deps.
		gotEmpty, err := B5(goldenFiles, [][]byte{})
		if err != nil {
			t.Fatalf("B5(empty deps) error = %v", err)
		}
		if !bytes.Equal(got, gotEmpty) {
			t.Fatalf("B5(empty deps) = %x, want %x", gotEmpty, got)
		}
	})

	t.Run("B5OneZeroDep", func(t *testing.T) {
		zeroDep := make([]byte, Size)
		got, err := B5(goldenFiles, [][]byte{zeroDep})
		if err != nil {
			t.Fatalf("B5(one zero dep) error = %v", err)
		}
		if gotStr := String(TypeB5, got); gotStr != goldenB5OneZero {
			t.Fatalf("B5(one zero dep) = %s, want %s", gotStr, goldenB5OneZero)
		}
	})
}

func TestManifestExactBytesAndSorting(t *testing.T) {
	entries := Entries(goldenFiles)
	got, err := Manifest(entries)
	if err != nil {
		t.Fatalf("Manifest() error = %v", err)
	}

	licenseDigest := hex.EncodeToString(Shake256([]byte("MIT\n")))
	protoDigest := hex.EncodeToString(Shake256([]byte("syntax = \"proto3\";\n\npackage acme.v1;\n")))
	// Raw byte-wise sort puts "LICENSE" ('L' = 0x4C) before "acme/v1/a.proto" ('a' = 0x61).
	want := "shake256:" + licenseDigest + "  LICENSE\n" +
		"shake256:" + protoDigest + "  acme/v1/a.proto\n"

	if string(got) != want {
		t.Fatalf("Manifest bytes mismatch:\ngot:\n%q\nwant:\n%q", string(got), want)
	}

	// Verify raw byte-wise sort across ASCII ordering: uppercase < '_' < lowercase < '~'.
	paths := []string{"~tilde.proto", "acme/v1/a.proto", "a.proto", "_under.proto", "Z.proto", "README.md", "LICENSE"}
	var files []File
	for _, p := range paths {
		files = append(files, File{Path: p, Content: []byte(p)})
	}
	m, err := Manifest(Entries(files))
	if err != nil {
		t.Fatalf("Manifest() error = %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(m), "\n"), "\n")
	wantOrder := []string{"LICENSE", "README.md", "Z.proto", "_under.proto", "a.proto", "acme/v1/a.proto", "~tilde.proto"}
	if len(lines) != len(wantOrder) {
		t.Fatalf("line count = %d, want %d", len(lines), len(wantOrder))
	}
	for i, line := range lines {
		_, p, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("line %d missing two-space separator: %q", i, line)
		}
		if p != wantOrder[i] {
			t.Fatalf("line %d path = %q, want %q", i, p, wantOrder[i])
		}
	}
}

func TestManifestEdgeCases(t *testing.T) {
	t.Run("Empty", func(t *testing.T) {
		got, err := Manifest(nil)
		if err != nil {
			t.Fatalf("Manifest(nil) error = %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("Manifest(nil) = %q, want empty", got)
		}
		fd, err := FilesDigest(nil)
		if err != nil {
			t.Fatalf("FilesDigest(nil) error = %v", err)
		}
		if !bytes.Equal(fd, Shake256(nil)) {
			t.Fatalf("FilesDigest(nil) = %x, want Shake256(nil) = %x", fd, Shake256(nil))
		}
	})

	t.Run("DuplicatePath", func(t *testing.T) {
		entries := []ManifestEntry{
			{Path: "a.proto", Digest: Shake256([]byte("1"))},
			{Path: "b.proto", Digest: Shake256([]byte("2"))},
			{Path: "a.proto", Digest: Shake256([]byte("3"))},
		}
		if _, err := Manifest(entries); err == nil {
			t.Fatal("Manifest(duplicate path) = nil error, want error")
		}
	})

	t.Run("InvalidPath", func(t *testing.T) {
		entries := []ManifestEntry{
			{Path: "/abs.proto", Digest: Shake256([]byte("1"))},
		}
		if _, err := Manifest(entries); err == nil {
			t.Fatal("Manifest(invalid path) = nil error, want error")
		}
	})

	t.Run("InvalidDigestLength", func(t *testing.T) {
		for _, badLen := range []int{0, 32, 63, 65} {
			entries := []ManifestEntry{
				{Path: "a.proto", Digest: make([]byte, badLen)},
			}
			if _, err := Manifest(entries); err == nil {
				t.Fatalf("Manifest(digest len %d) = nil error, want error", badLen)
			}
		}
	})

	t.Run("DoesNotMutateInput", func(t *testing.T) {
		entries := []ManifestEntry{
			{Path: "z.proto", Digest: Shake256([]byte("z"))},
			{Path: "a.proto", Digest: Shake256([]byte("a"))},
		}
		if _, err := Manifest(entries); err != nil {
			t.Fatalf("Manifest() error = %v", err)
		}
		if entries[0].Path != "z.proto" || entries[1].Path != "a.proto" {
			t.Fatalf("Manifest mutated input slice: %+v", entries)
		}
	})
}

func TestB5OrderIndependenceAndTransitiveDeps(t *testing.T) {
	files := []File{
		{Path: "acme/v1/a.proto", Content: []byte("syntax = \"proto3\";\npackage acme.v1;\n")},
		{Path: "acme/v1/b.proto", Content: []byte("syntax = \"proto3\";\npackage acme.v1;\nmessage B {}\n")},
		{Path: "LICENSE", Content: []byte("Apache-2.0\n")},
		{Path: "README.md", Content: []byte("# Acme\n")},
	}
	deps := [][]byte{
		Shake256([]byte("dep-1")),
		Shake256([]byte("dep-2")),
		Shake256([]byte("dep-3")),
		make([]byte, Size),
	}

	baseline, err := B5(files, deps)
	if err != nil {
		t.Fatalf("B5 baseline error = %v", err)
	}

	rng := rand.New(rand.NewSource(42))
	for iter := range 20 {
		fCopy := append([]File(nil), files...)
		dCopy := append([][]byte(nil), deps...)
		rng.Shuffle(len(fCopy), func(i, j int) { fCopy[i], fCopy[j] = fCopy[j], fCopy[i] })
		rng.Shuffle(len(dCopy), func(i, j int) { dCopy[i], dCopy[j] = dCopy[j], dCopy[i] })

		got, err := B5(fCopy, dCopy)
		if err != nil {
			t.Fatalf("iter %d: B5 error = %v", iter, err)
		}
		if !bytes.Equal(got, baseline) {
			t.Fatalf("iter %d: B5 = %x, want %x", iter, got, baseline)
		}
	}

	// Verify caller's dep slice was not mutated.
	if !bytes.Equal(deps[0], Shake256([]byte("dep-1"))) {
		t.Fatal("B5 mutated caller deps slice")
	}

	t.Run("RecursiveTransitiveChain", func(t *testing.T) {
		// Chain: A -> B -> C (so A's transitive deps are {B, C}; B's transitive deps are {C}).
		filesC := []File{{Path: "c/v1/c.proto", Content: []byte("syntax = \"proto3\";\npackage c.v1;\n")}}
		filesB := []File{{Path: "b/v1/b.proto", Content: []byte("syntax = \"proto3\";\npackage b.v1;\nimport \"c/v1/c.proto\";\n")}}
		filesA := []File{{Path: "a/v1/a.proto", Content: []byte("syntax = \"proto3\";\npackage a.v1;\nimport \"b/v1/b.proto\";\n")}}

		b5C, err := B5(filesC, nil)
		if err != nil {
			t.Fatalf("B5(C) error = %v", err)
		}
		b5B, err := B5(filesB, [][]byte{b5C})
		if err != nil {
			t.Fatalf("B5(B) error = %v", err)
		}
		b5A1, err := B5(filesA, [][]byte{b5B, b5C})
		if err != nil {
			t.Fatalf("B5(A) error = %v", err)
		}
		b5A2, err := B5(filesA, [][]byte{b5C, b5B})
		if err != nil {
			t.Fatalf("B5(A reversed deps) error = %v", err)
		}
		if !bytes.Equal(b5A1, b5A2) {
			t.Fatal("B5(A) depended on dep slice ordering")
		}

		// Mutating leaf dependency C must change B and A digests.
		filesCMod := []File{{Path: "c/v1/c.proto", Content: []byte("syntax = \"proto3\";\npackage c.v1;\nmessage C {}\n")}}
		b5CMod, err := B5(filesCMod, nil)
		if err != nil {
			t.Fatalf("B5(C mod) error = %v", err)
		}
		b5BMod, err := B5(filesB, [][]byte{b5CMod})
		if err != nil {
			t.Fatalf("B5(B mod) error = %v", err)
		}
		b5AMod, err := B5(filesA, [][]byte{b5BMod, b5CMod})
		if err != nil {
			t.Fatalf("B5(A mod) error = %v", err)
		}
		if bytes.Equal(b5C, b5CMod) || bytes.Equal(b5B, b5BMod) || bytes.Equal(b5A1, b5AMod) {
			t.Fatal("mutating leaf transitive dependency failed to propagate to parent B5 digests")
		}
	})

	t.Run("NoDedupOfDeps", func(t *testing.T) {
		d := Shake256([]byte("same-dep"))
		one, err := B5(goldenFiles, [][]byte{d})
		if err != nil {
			t.Fatalf("B5(1 dep) error = %v", err)
		}
		two, err := B5(goldenFiles, [][]byte{d, d})
		if err != nil {
			t.Fatalf("B5(2 identical deps) error = %v", err)
		}
		if bytes.Equal(one, two) {
			t.Fatal("B5 deduplicated depB5, violating spec §4.3")
		}
	})

	t.Run("InvalidDepDigestLength", func(t *testing.T) {
		for _, bad := range [][]byte{nil, {}, make([]byte, 32), make([]byte, 65)} {
			if _, err := B5(goldenFiles, [][]byte{bad}); err == nil {
				t.Fatalf("B5(dep len %d) = nil error, want error", len(bad))
			}
		}
	})
}

func TestB4(t *testing.T) {
	baseFiles := []File{
		{Path: "acme/v1/a.proto", Content: []byte("syntax = \"proto3\";\npackage acme.v1;\n")},
		{Path: "LICENSE", Content: []byte("MIT\n")},
	}
	yamlContent := []byte("version: v1\nname: localhost:8080/acme/mod\n")
	lockContent := []byte("# Generated by buf. DO NOT EDIT.\nversion: v1\n")

	b4NoV1, err := B4(baseFiles, nil, nil)
	if err != nil {
		t.Fatalf("B4(nil, nil) error = %v", err)
	}
	fd, err := FilesDigest(baseFiles)
	if err != nil {
		t.Fatalf("FilesDigest error = %v", err)
	}
	if !bytes.Equal(b4NoV1, fd) {
		t.Fatalf("B4(nil, nil) = %x, want FilesDigest = %x", b4NoV1, fd)
	}

	b4WithYAML, err := B4(baseFiles, &File{Path: "buf.yaml", Content: yamlContent}, nil)
	if err != nil {
		t.Fatalf("B4(yaml, nil) error = %v", err)
	}
	if bytes.Equal(b4NoV1, b4WithYAML) {
		t.Fatal("adding buf.yaml did not change B4 digest")
	}

	b4WithBoth, err := B4(
		baseFiles,
		&File{Path: "buf.yaml", Content: yamlContent},
		&File{Path: "buf.lock", Content: lockContent},
	)
	if err != nil {
		t.Fatalf("B4(yaml, lock) error = %v", err)
	}
	if bytes.Equal(b4WithYAML, b4WithBoth) {
		t.Fatal("adding buf.lock did not change B4 digest")
	}

	// Verify exact manifest includes "buf.yaml" and "buf.lock" under those exact names.
	expectedManifest, err := Manifest(Entries([]File{
		baseFiles[0],
		baseFiles[1],
		{Path: "buf.yaml", Content: yamlContent},
		{Path: "buf.lock", Content: lockContent},
	}))
	if err != nil {
		t.Fatalf("Manifest() error = %v", err)
	}
	if !strings.Contains(string(expectedManifest), "  buf.yaml\n") || !strings.Contains(string(expectedManifest), "  buf.lock\n") {
		t.Fatalf("manifest missing buf.yaml/buf.lock entries:\n%s", expectedManifest)
	}
	if want := Shake256(expectedManifest); !bytes.Equal(b4WithBoth, want) {
		t.Fatalf("B4(yaml, lock) = %x, want %x", b4WithBoth, want)
	}

	// Passing v1 files with empty or alternate Path still puts them under exact names buf.yaml / buf.lock.
	b4NormalizedNames, err := B4(
		baseFiles,
		&File{Content: yamlContent},
		&File{Path: "ignored/path.lock", Content: lockContent},
	)
	if err != nil {
		t.Fatalf("B4(normalized names) error = %v", err)
	}
	if !bytes.Equal(b4WithBoth, b4NormalizedNames) {
		t.Fatal("B4 did not map v1BufYAML/v1BufLock to exact names buf.yaml and buf.lock")
	}

	// B4 is unaffected by dependency digests (depends only on files + v1 files, unlike B5).
	b5WithDep, err := B5(baseFiles, [][]byte{make([]byte, Size)})
	if err != nil {
		t.Fatalf("B5 error = %v", err)
	}
	if bytes.Equal(b4NoV1, b5WithDep) {
		t.Fatal("B4 unexpectedly matched B5 with deps")
	}

	// Duplicate buf.yaml if already in files must error.
	withBufYAML := append(append([]File(nil), baseFiles...), File{Path: "buf.yaml", Content: yamlContent})
	if _, err := B4(withBufYAML, &File{Path: "buf.yaml", Content: yamlContent}, nil); err == nil {
		t.Fatal("B4 with duplicate buf.yaml = nil error, want error")
	}
}

func TestValidatePath(t *testing.T) {
	valid := []string{
		"a.proto",
		"a/b/c.proto",
		"LICENSE",
		"README.md",
		"acme/v1/a.proto",
		".hidden/a.proto",
		"a..b/c.proto",
	}
	for _, p := range valid {
		if err := ValidatePath(p); err != nil {
			t.Errorf("ValidatePath(%q) = %v, want nil", p, err)
		}
	}

	invalid := []string{
		"",
		"/a.proto",
		"a/../b.proto",
		"./a.proto",
		`a\b.proto`,
		"a//b.proto",
		".",
		"..",
		"../a.proto",
		"../../a.proto",
		"a/./b.proto",
		"a/..",
		"a/.",
		"a/b/",
		"a/b.proto\n",
		"a/b.proto\r",
		"a/b.proto\x00",
	}
	for _, p := range invalid {
		if err := ValidatePath(p); err == nil {
			t.Errorf("ValidatePath(%q) = nil, want error", p)
		}
	}
}

func TestFileTypeForPath(t *testing.T) {
	cases := []struct {
		path     string
		wantType int
		wantOK   bool
	}{
		{path: "a.proto", wantType: 1, wantOK: true},
		{path: "acme/v1/a.proto", wantType: 1, wantOK: true},
		{path: "a/b/c/d.proto", wantType: 1, wantOK: true},
		{path: "buf.md", wantType: 2, wantOK: true},
		{path: "README.md", wantType: 2, wantOK: true},
		{path: "README.markdown", wantType: 2, wantOK: true},
		{path: "LICENSE", wantType: 3, wantOK: true},

		// Root-only docs/license rejected in subdirectories.
		{path: "sub/LICENSE", wantType: 0, wantOK: false},
		{path: "sub/README.md", wantType: 0, wantOK: false},
		{path: "sub/README.markdown", wantType: 0, wantOK: false},
		{path: "sub/buf.md", wantType: 0, wantOK: false},

		// Non-module files and malformed paths rejected.
		{path: "foo.txt", wantType: 0, wantOK: false},
		{path: "buf.yaml", wantType: 0, wantOK: false},
		{path: "buf.lock", wantType: 0, wantOK: false},
		{path: ".proto", wantType: 0, wantOK: false},
		{path: "sub/.proto", wantType: 0, wantOK: false},
		{path: "a.proto.bak", wantType: 0, wantOK: false},
		{path: "A.PROTO", wantType: 0, wantOK: false},
		{path: "license", wantType: 0, wantOK: false},
		{path: "readme.md", wantType: 0, wantOK: false},
		{path: "/a.proto", wantType: 0, wantOK: false},
		{path: "a/../b.proto", wantType: 0, wantOK: false},
		{path: "", wantType: 0, wantOK: false},
	}

	for _, tc := range cases {
		gotType, gotOK := FileTypeForPath(tc.path)
		if gotType != tc.wantType || gotOK != tc.wantOK {
			t.Errorf("FileTypeForPath(%q) = (%d, %v), want (%d, %v)", tc.path, gotType, gotOK, tc.wantType, tc.wantOK)
		}
	}
}

func TestStringAndParse(t *testing.T) {
	val := Shake256([]byte("hello protobuf-registry"))

	for _, typ := range []Type{TypeB4, TypeB5} {
		s := String(typ, val)
		gotType, gotVal, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q) error = %v", s, err)
		}
		if gotType != typ {
			t.Fatalf("Parse(%q) type = %v, want %v", s, gotType, typ)
		}
		if !bytes.Equal(gotVal, val) {
			t.Fatalf("Parse(%q) value mismatch", s)
		}
	}

	if got := String(Type(99), val); got != "" {
		t.Fatalf("String(unknown) = %q, want empty", got)
	}

	validHex := hex.EncodeToString(val)
	upperHex := strings.ToUpper(validHex)
	mixedHex := "A" + validHex[1:]

	invalid := []string{
		"",
		"nocolon",
		":" + validHex,
		"b4:" + validHex,
		"sha256:" + validHex,
		"B5:" + validHex,
		"SHAKE256:" + validHex,
		"b5:",
		"shake256:",
		"b5:" + validHex[:126],
		"b5:" + validHex + "00",
		"shake256:" + validHex[:126],
		"b5:" + upperHex,
		"shake256:" + upperHex,
		"b5:" + mixedHex,
		"b5:" + strings.Repeat("0", 127) + "g",
		"b5:" + validHex + "\n",
	}

	for _, s := range invalid {
		if _, _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) = nil error, want error", s)
		}
	}
}
