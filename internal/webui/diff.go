package webui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
)

const (
	// diffContextLines is the number of unchanged lines shown around each change hunk.
	diffContextLines = 3
	// diffMaxFiles caps the number of changed files rendered in a single diff view.
	diffMaxFiles = 200
	// diffMaxFileBytes caps per-file size (512 KiB) before line-level diffing is skipped.
	diffMaxFileBytes = 512 * 1024
	// diffMaxEditSteps bounds Myers O(ND) edit distance so pathological inputs
	// degrade gracefully instead of spiking memory or CPU.
	diffMaxEditSteps = 1500
	// diffMaxPredecessorPages bounds ListCommits pagination when locating a
	// commit's chronological predecessor (40 * 250 = 10,000 commits).
	diffMaxPredecessorPages = 40
	// diffMinShortPrefixLen is the minimum hex length accepted as a short commit prefix.
	diffMinShortPrefixLen = 4
)

// FileDiffStatus classifies a file across base and head commits.
type FileDiffStatus string

const (
	FileDiffAdded     FileDiffStatus = "added"
	FileDiffRemoved   FileDiffStatus = "removed"
	FileDiffModified  FileDiffStatus = "modified"
	FileDiffUnchanged FileDiffStatus = "unchanged"
)

// DiffLineKind classifies a single line inside a unified diff hunk.
type DiffLineKind string

const (
	DiffLineContext DiffLineKind = "context"
	DiffLineAdd     DiffLineKind = "add"
	DiffLineDel     DiffLineKind = "del"
)

// DiffLine is one line in a unified diff hunk.
type DiffLine struct {
	Kind    DiffLineKind
	OldLine int    // 1-based line number in base file; 0 for added lines
	NewLine int    // 1-based line number in head file; 0 for removed lines
	Text    string // line content without trailing newline
}

// DiffHunk is one unified diff hunk (e.g. @@ -10,7 +10,9 @@).
type DiffHunk struct {
	OldStart int
	OldCount int
	NewStart int
	NewCount int
	Header   string
	Lines    []DiffLine
}

// FileDiff is the diff result for a single file path.
type FileDiff struct {
	Path      string
	Status    FileDiffStatus
	Additions int
	Deletions int
	Hunks     []DiffHunk
	Binary    bool
	TooLarge  bool
	Notice    string
}

// CommitDiff summarizes and holds per-file diffs between two commit trees.
type CommitDiff struct {
	Files          []FileDiff
	FilesChanged   int
	UnchangedCount int
	TotalAdditions int
	TotalDeletions int
	Truncated      bool
	OmittedFiles   int
}

// DiffFileInput describes one file in a base or head commit tree. Content may
// be left nil when a lazy reader callback is passed to ComputeCommitDiff.
type DiffFileInput struct {
	Path      string
	Digest    []byte
	SizeBytes int64
	Content   []byte
}

// ClassifyFileStatus compares optional base and head file entries, checking
// content digests first when available.
func ClassifyFileStatus(base, head *DiffFileInput) FileDiffStatus {
	switch {
	case base == nil && head == nil:
		return FileDiffUnchanged
	case base == nil:
		return FileDiffAdded
	case head == nil:
		return FileDiffRemoved
	}
	if len(base.Digest) > 0 && len(head.Digest) > 0 {
		if bytes.Equal(base.Digest, head.Digest) {
			return FileDiffUnchanged
		}
		return FileDiffModified
	}
	if bytes.Equal(base.Content, head.Content) {
		return FileDiffUnchanged
	}
	return FileDiffModified
}

// ComputeCommitDiff compares baseFiles against headFiles with bounded file
// count and per-file byte limits. Unchanged files (equal blob digests) are
// skipped without invoking readBase or readHead.
func ComputeCommitDiff(
	baseFiles, headFiles []DiffFileInput,
	maxFiles int,
	maxFileBytes int64,
	readBase func(paths []string) (map[string][]byte, error),
	readHead func(paths []string) (map[string][]byte, error),
) (CommitDiff, error) {
	if maxFiles <= 0 {
		maxFiles = diffMaxFiles
	}
	if maxFileBytes <= 0 {
		maxFileBytes = diffMaxFileBytes
	}

	baseByPath := make(map[string]DiffFileInput, len(baseFiles))
	headByPath := make(map[string]DiffFileInput, len(headFiles))
	allPathsSet := make(map[string]struct{}, len(baseFiles)+len(headFiles))
	for _, f := range baseFiles {
		baseByPath[f.Path] = f
		allPathsSet[f.Path] = struct{}{}
	}
	for _, f := range headFiles {
		headByPath[f.Path] = f
		allPathsSet[f.Path] = struct{}{}
	}

	allPaths := make([]string, 0, len(allPathsSet))
	for p := range allPathsSet {
		allPaths = append(allPaths, p)
	}
	slices.Sort(allPaths)

	type candidate struct {
		path   string
		status FileDiffStatus
		base   *DiffFileInput
		head   *DiffFileInput
	}
	var changed []candidate
	var out CommitDiff

	for _, p := range allPaths {
		var bp, hp *DiffFileInput
		if bf, ok := baseByPath[p]; ok {
			b := bf
			bp = &b
		}
		if hf, ok := headByPath[p]; ok {
			h := hf
			hp = &h
		}
		status := ClassifyFileStatus(bp, hp)
		if status == FileDiffUnchanged {
			out.UnchangedCount++
			continue
		}
		changed = append(changed, candidate{path: p, status: status, base: bp, head: hp})
	}

	out.FilesChanged = len(changed)
	if len(changed) > maxFiles {
		out.Truncated = true
		out.OmittedFiles = len(changed) - maxFiles
		changed = changed[:maxFiles]
	}

	var needBase, needHead []string
	tooLargeIdx := make([]bool, len(changed))
	for i, c := range changed {
		if fileInputSize(c.base) > maxFileBytes || fileInputSize(c.head) > maxFileBytes {
			tooLargeIdx[i] = true
			continue
		}
		if c.base != nil && c.base.Content == nil && readBase != nil {
			needBase = append(needBase, c.path)
		}
		if c.head != nil && c.head.Content == nil && readHead != nil {
			needHead = append(needHead, c.path)
		}
	}

	var baseContents, headContents map[string][]byte
	var err error
	if len(needBase) > 0 && readBase != nil {
		baseContents, err = readBase(needBase)
		if err != nil {
			return CommitDiff{}, err
		}
	}
	if len(needHead) > 0 && readHead != nil {
		headContents, err = readHead(needHead)
		if err != nil {
			return CommitDiff{}, err
		}
	}

	out.Files = make([]FileDiff, 0, len(changed))
	for i, c := range changed {
		fd := FileDiff{Path: c.path, Status: c.status}
		if tooLargeIdx[i] {
			fd.TooLarge = true
			fd.Notice = fmt.Sprintf("Diff omitted: file exceeds %s limit.", formatByteLimit(maxFileBytes))
			out.Files = append(out.Files, fd)
			continue
		}

		var baseBytes, headBytes []byte
		if c.base != nil {
			if c.base.Content != nil {
				baseBytes = c.base.Content
			} else if baseContents != nil {
				baseBytes = baseContents[c.path]
			}
		}
		if c.head != nil {
			if c.head.Content != nil {
				headBytes = c.head.Content
			} else if headContents != nil {
				headBytes = headContents[c.path]
			}
		}

		if int64(len(baseBytes)) > maxFileBytes || int64(len(headBytes)) > maxFileBytes {
			fd.TooLarge = true
			fd.Notice = fmt.Sprintf("Diff omitted: file exceeds %s limit.", formatByteLimit(maxFileBytes))
			out.Files = append(out.Files, fd)
			continue
		}
		if isBinaryContent(baseBytes) || isBinaryContent(headBytes) {
			fd.Binary = true
			fd.Notice = "Binary file not shown."
			out.Files = append(out.Files, fd)
			continue
		}

		hunks, adds, dels := GenerateUnifiedDiff(baseBytes, headBytes, diffContextLines)
		fd.Hunks = hunks
		fd.Additions = adds
		fd.Deletions = dels
		out.TotalAdditions += adds
		out.TotalDeletions += dels
		if len(hunks) == 0 {
			switch c.status {
			case FileDiffAdded:
				fd.Notice = "Empty file added."
			case FileDiffRemoved:
				fd.Notice = "Empty file removed."
			case FileDiffModified:
				fd.Notice = "Line endings or trailing newline changed (no line-level diff)."
			}
		}
		out.Files = append(out.Files, fd)
	}

	return out, nil
}

func fileInputSize(f *DiffFileInput) int64 {
	if f == nil {
		return 0
	}
	if f.SizeBytes > 0 {
		return f.SizeBytes
	}
	return int64(len(f.Content))
}

func formatByteLimit(n int64) string {
	if n%(1024*1024) == 0 {
		return fmt.Sprintf("%d MiB", n/(1024*1024))
	}
	if n%1024 == 0 {
		return fmt.Sprintf("%d KiB", n/1024)
	}
	return fmt.Sprintf("%d bytes", n)
}

// isBinaryContent treats content containing a NUL byte or invalid UTF-8 as binary.
func isBinaryContent(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	return bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b)
}

func splitDiffLines(content []byte) []string {
	if len(content) == 0 {
		return nil
	}
	s := strings.ReplaceAll(string(content), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// GenerateUnifiedDiff computes unified diff hunks with contextLines lines of
// context, returning the hunks along with total added and removed line counts.
func GenerateUnifiedDiff(base, head []byte, contextLines int) ([]DiffHunk, int, int) {
	if contextLines < 0 {
		contextLines = 0
	}
	a := splitDiffLines(base)
	b := splitDiffLines(head)
	if len(a) == 0 && len(b) == 0 {
		return nil, 0, 0
	}
	ops := diffLinesMyers(a, b)
	var adds, dels int
	for _, op := range ops {
		switch op.Kind {
		case DiffLineAdd:
			adds++
		case DiffLineDel:
			dels++
		}
	}
	hunks := buildUnifiedHunks(ops, contextLines)
	return hunks, adds, dels
}

// diffLinesMyers produces an aligned sequence of context, deletion, and
// addition operations turning a into b using Myers' O(ND) shortest edit script
// bounded by diffMaxEditSteps.
func diffLinesMyers(a, b []string) []DiffLine {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	ops := make([]DiffLine, 0, len(a)+len(b))
	for i := range prefix {
		ops = append(ops, DiffLine{
			Kind:    DiffLineContext,
			OldLine: i + 1,
			NewLine: i + 1,
			Text:    a[i],
		})
	}

	am := a[prefix : len(a)-suffix]
	bm := b[prefix : len(b)-suffix]
	switch {
	case len(am) == 0 && len(bm) == 0:
		// Identical lines.
	case len(am) == 0:
		for i, line := range bm {
			ops = append(ops, DiffLine{Kind: DiffLineAdd, NewLine: prefix + i + 1, Text: line})
		}
	case len(bm) == 0:
		for i, line := range am {
			ops = append(ops, DiffLine{Kind: DiffLineDel, OldLine: prefix + i + 1, Text: line})
		}
	default:
		ops = append(ops, myersMiddle(am, bm, prefix, prefix)...)
	}

	aTail := len(a) - suffix
	bTail := len(b) - suffix
	for i := range suffix {
		ops = append(ops, DiffLine{
			Kind:    DiffLineContext,
			OldLine: aTail + i + 1,
			NewLine: bTail + i + 1,
			Text:    a[aTail+i],
		})
	}
	return ops
}

func myersMiddle(a, b []string, oldOffset, newOffset int) []DiffLine {
	n, m := len(a), len(b)
	maxD := n + m
	if maxD > diffMaxEditSteps {
		maxD = diffMaxEditSteps
	}

	v := make([]int32, 2*maxD+1)
	trace := make([][]int32, 0, min(maxD+1, 64))
	foundD := -1

	for d := 0; d <= maxD; d++ {
		for k := -d; k <= d; k += 2 {
			var x int32
			switch {
			case d == 0:
				x = 0
			case k == -d || (k != d && v[k-1+maxD] < v[k+1+maxD]):
				x = v[k+1+maxD]
			default:
				x = v[k-1+maxD] + 1
			}
			y := x - int32(k)
			for x >= 0 && y >= 0 && int(x) < n && int(y) < m && a[x] == b[y] {
				x++
				y++
			}
			v[k+maxD] = x
			if int(x) == n && int(y) == m {
				foundD = d
				break
			}
		}
		if foundD >= 0 {
			break
		}
		snap := make([]int32, 2*d+1)
		copy(snap, v[maxD-d:maxD+d+1])
		trace = append(trace, snap)
	}

	if foundD < 0 {
		// Edit distance exceeded diffMaxEditSteps: fall back to a clean block replacement.
		fallback := make([]DiffLine, 0, n+m)
		for i, line := range a {
			fallback = append(fallback, DiffLine{Kind: DiffLineDel, OldLine: oldOffset + i + 1, Text: line})
		}
		for i, line := range b {
			fallback = append(fallback, DiffLine{Kind: DiffLineAdd, NewLine: newOffset + i + 1, Text: line})
		}
		return fallback
	}

	rev := make([]DiffLine, 0, n+m)
	x, y := n, m
	for d := foundD; d > 0; d-- {
		prevV := trace[d-1]
		k := x - y
		var prevK int
		if k == -d || (k != d && prevV[k-1+(d-1)] < prevV[k+1+(d-1)]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := int(prevV[prevK+(d-1)])
		prevY := prevX - prevK

		for x > prevX && y > prevY {
			x--
			y--
			rev = append(rev, DiffLine{
				Kind:    DiffLineContext,
				OldLine: oldOffset + x + 1,
				NewLine: newOffset + y + 1,
				Text:    a[x],
			})
		}
		if x > prevX {
			x--
			rev = append(rev, DiffLine{
				Kind:    DiffLineDel,
				OldLine: oldOffset + x + 1,
				Text:    a[x],
			})
		} else {
			y--
			rev = append(rev, DiffLine{
				Kind:    DiffLineAdd,
				NewLine: newOffset + y + 1,
				Text:    b[y],
			})
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, DiffLine{
			Kind:    DiffLineContext,
			OldLine: oldOffset + x + 1,
			NewLine: newOffset + y + 1,
			Text:    a[x],
		})
	}
	slices.Reverse(rev)
	return rev
}

func buildUnifiedHunks(ops []DiffLine, contextLines int) []DiffHunk {
	type span struct{ start, end int }
	var spans []span
	for i, op := range ops {
		if op.Kind == DiffLineContext {
			continue
		}
		s := max(0, i-contextLines)
		e := min(len(ops), i+contextLines+1)
		if len(spans) > 0 && s <= spans[len(spans)-1].end {
			if e > spans[len(spans)-1].end {
				spans[len(spans)-1].end = e
			}
		} else {
			spans = append(spans, span{start: s, end: e})
		}
	}
	if len(spans) == 0 {
		return nil
	}

	hunks := make([]DiffHunk, 0, len(spans))
	oldSeen, newSeen := 0, 0
	pos := 0
	for _, sp := range spans {
		for pos < sp.start {
			if ops[pos].Kind != DiffLineAdd {
				oldSeen++
			}
			if ops[pos].Kind != DiffLineDel {
				newSeen++
			}
			pos++
		}
		oldBefore, newBefore := oldSeen, newSeen
		oldCount, newCount := 0, 0
		lines := make([]DiffLine, 0, sp.end-sp.start)
		for pos < sp.end {
			op := ops[pos]
			lines = append(lines, op)
			if op.Kind != DiffLineAdd {
				oldSeen++
				oldCount++
			}
			if op.Kind != DiffLineDel {
				newSeen++
				newCount++
			}
			pos++
		}
		oldStart := oldBefore
		if oldCount > 0 {
			oldStart = oldBefore + 1
		}
		newStart := newBefore
		if newCount > 0 {
			newStart = newBefore + 1
		}
		hunks = append(hunks, DiffHunk{
			OldStart: oldStart,
			OldCount: oldCount,
			NewStart: newStart,
			NewCount: newCount,
			Header:   fmt.Sprintf("@@ -%d,%d +%d,%d @@", oldStart, oldCount, newStart, newCount),
			Lines:    lines,
		})
	}
	return hunks
}

// ---- HTTP handlers ----

type diffRefView struct {
	Display  string
	CommitID string
	ShowID   bool
	FilesURL string
	DocsURL  string
}

type diffData struct {
	Header       moduleHeader
	IsCommitDiff bool
	Base         diffRefView
	Head         diffRefView
	HeadAuthor   string
	HeadCreated  string
	Diff         CommitDiff
}

// compareRedirect handles GET /{owner}/{module}/compare?base=X&head=Y so the
// compare form works cleanly with zero JavaScript (CSP default-src 'self').
func (h *Handler) compareRedirect(w http.ResponseWriter, r *http.Request) {
	_, hdr, err := h.loadModule(r, "commits")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	base := strings.TrimSpace(r.URL.Query().Get("base"))
	head := strings.TrimSpace(r.URL.Query().Get("head"))
	if base == "" || head == "" {
		h.redirect(w, r, "/"+url.PathEscape(hdr.Owner)+"/"+url.PathEscape(hdr.Name)+"/commits")
		return
	}
	target := "/" + url.PathEscape(hdr.Owner) + "/" + url.PathEscape(hdr.Name) +
		"/compare/" + url.PathEscape(base) + "..." + url.PathEscape(head)
	h.redirect(w, r, target)
}

// comparePage handles GET /{owner}/{module}/compare/{spec} where {spec} is {base}...{head}.
func (h *Handler) comparePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m, hdr, err := h.loadModule(r, "commits")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	spec := r.PathValue("spec")
	baseRef, headRef, ok := strings.Cut(spec, "...")
	if !ok || baseRef == "" || headRef == "" || strings.Contains(headRef, "...") {
		h.renderError(w, r, http.StatusNotFound)
		return
	}

	baseCommit, err := h.resolveDiffRef(ctx, m, hdr, baseRef)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	headCommit, err := h.resolveDiffRef(ctx, m, hdr, headRef)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	diff, err := h.computeCommitsDiff(ctx, &baseCommit, headCommit)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	hdr.Ref = headCommit.ID
	baseView := makeDiffRefView(hdr.Owner, hdr.Name, baseRef, baseCommit.ID)
	headView := makeDiffRefView(hdr.Owner, hdr.Name, headRef, headCommit.ID)
	data := diffData{
		Header: hdr,
		Base:   baseView,
		Head:   headView,
		Diff:   diff,
	}
	title := fmt.Sprintf("%s/%s · compare %s…%s", hdr.Owner, hdr.Name, baseView.Display, headView.Display)
	h.render(w, r, http.StatusOK, "diff", title, data)
}

// commitDiffPage handles GET /{owner}/{module}/commits/{commitID}/diff, diffing
// the commit against its chronological predecessor on the module (or an empty
// tree for the initial commit).
func (h *Handler) commitDiffPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m, hdr, err := h.loadModule(r, "commits")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	commitRef := r.PathValue("commitID")
	headCommit, err := h.resolveDiffRef(ctx, m, hdr, commitRef)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	predCommit, hasPred, err := h.findPredecessorCommit(ctx, m.ID, headCommit.ID)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	var basePtr *storage.Commit
	if hasPred {
		basePtr = &predCommit
	}
	diff, err := h.computeCommitsDiff(ctx, basePtr, headCommit)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	users := usernames{h: h}
	author, err := users.name(ctx, headCommit.CreatedByUserID)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	hdr.Ref = headCommit.ID
	var baseView diffRefView
	if hasPred {
		baseView = makeDiffRefView(hdr.Owner, hdr.Name, predCommit.ID, predCommit.ID)
	} else {
		baseView = diffRefView{Display: "empty tree"}
	}
	headView := makeDiffRefView(hdr.Owner, hdr.Name, headCommit.ID, headCommit.ID)
	data := diffData{
		Header:       hdr,
		IsCommitDiff: true,
		Base:         baseView,
		Head:         headView,
		HeadAuthor:   author,
		HeadCreated:  fmtTime(headCommit.CreateTime),
		Diff:         diff,
	}
	title := fmt.Sprintf("%s/%s · commit %s", hdr.Owner, hdr.Name, shortID(headCommit.ID))
	h.render(w, r, http.StatusOK, "diff", title, data)
}

// resolveDiffRef resolves a label name, full commit ID (dashed or dashless),
// or unique short commit prefix scoped strictly to module m.
func (h *Handler) resolveDiffRef(ctx context.Context, m storage.Module, hdr moduleHeader, ref string) (storage.Commit, error) {
	c, err := h.reg.ResolveCommit(ctx, registry.ResourceRefInput{
		Owner:  hdr.Owner,
		Module: hdr.Name,
		Ref:    ref,
	})
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return storage.Commit{}, err
	}
	if !isShortCommitPrefix(ref) {
		return storage.Commit{}, err
	}
	matches, _, listErr := h.reg.ListCommits(ctx, registry.ListCommitsInput{
		Resource: registry.ResourceRefInput{ID: m.ID},
		Page:     storage.Page{Size: 2},
		IDQuery:  ref,
	})
	if listErr != nil {
		return storage.Commit{}, listErr
	}
	if len(matches) != 1 {
		return storage.Commit{}, storage.ErrNotFound
	}
	return h.reg.ResolveCommit(ctx, registry.ResourceRefInput{ID: matches[0].ID})
}

func isShortCommitPrefix(ref string) bool {
	cleaned := strings.ReplaceAll(ref, "-", "")
	if len(cleaned) < diffMinShortPrefixLen || len(cleaned) > 32 {
		return false
	}
	for i := range len(cleaned) {
		ch := cleaned[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return true
}

// findPredecessorCommit finds the immediate chronological predecessor of
// headID on moduleID. Returns (zero, false, nil) when headID is the initial commit.
func (h *Handler) findPredecessorCommit(ctx context.Context, moduleID, headID string) (storage.Commit, bool, error) {
	page := storage.Page{Size: storage.MaxPageSize}
	foundHead := false
	for range diffMaxPredecessorPages {
		commits, next, err := h.reg.ListCommits(ctx, registry.ListCommitsInput{
			Resource: registry.ResourceRefInput{ID: moduleID},
			Page:     page,
			Desc:     true,
		})
		if err != nil {
			return storage.Commit{}, false, err
		}
		for _, c := range commits {
			if foundHead {
				pred, err := h.reg.ResolveCommit(ctx, registry.ResourceRefInput{ID: c.ID})
				if err != nil {
					return storage.Commit{}, false, err
				}
				return pred, true, nil
			}
			if c.ID == headID {
				foundHead = true
			}
		}
		if next == "" {
			break
		}
		page.Token = next
	}
	return storage.Commit{}, false, nil
}

func (h *Handler) computeCommitsDiff(ctx context.Context, base *storage.Commit, head storage.Commit) (CommitDiff, error) {
	var baseInputs []DiffFileInput
	var readBase func(paths []string) (map[string][]byte, error)
	if base != nil {
		baseInputs = commitFilesToDiffInputs(base.Files)
		baseID := base.ID
		readBase = func(paths []string) (map[string][]byte, error) {
			return h.downloadCommitFiles(ctx, baseID, paths)
		}
	}
	headInputs := commitFilesToDiffInputs(head.Files)
	readHead := func(paths []string) (map[string][]byte, error) {
		return h.downloadCommitFiles(ctx, head.ID, paths)
	}
	return ComputeCommitDiff(baseInputs, headInputs, diffMaxFiles, diffMaxFileBytes, readBase, readHead)
}

func commitFilesToDiffInputs(files []storage.CommitFile) []DiffFileInput {
	out := make([]DiffFileInput, len(files))
	for i, f := range files {
		out[i] = DiffFileInput{
			Path:      f.Path,
			Digest:    f.Digest,
			SizeBytes: f.SizeBytes,
		}
	}
	return out
}

func (h *Handler) downloadCommitFiles(ctx context.Context, commitID string, paths []string) (map[string][]byte, error) {
	contents, err := h.reg.Download(ctx, []registry.DownloadInput{{
		Resource: registry.ResourceRefInput{ID: commitID},
		Paths:    paths,
	}})
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(contents[0].Files))
	for _, f := range contents[0].Files {
		out[f.Path] = f.Content
	}
	return out, nil
}

func makeDiffRefView(owner, module, ref, commitID string) diffRefView {
	short := shortID(commitID)
	display := ref
	urlRef := ref
	if norm, err := registry.NormalizeCommitID(ref); err == nil && norm == commitID {
		display = short
		urlRef = commitID
	} else if isShortCommitPrefix(ref) && strings.HasPrefix(commitID, strings.ToLower(strings.ReplaceAll(ref, "-", ""))) {
		// Resolve short prefixes to canonical commit URLs while showing the short ID.
		display = short
		urlRef = commitID
	}
	base := "/" + url.PathEscape(owner) + "/" + url.PathEscape(module)
	return diffRefView{
		Display:  display,
		CommitID: commitID,
		ShowID:   display != short,
		FilesURL: base + "/files/" + url.PathEscape(urlRef),
		DocsURL:  base + "/docs/" + url.PathEscape(urlRef),
	}
}
