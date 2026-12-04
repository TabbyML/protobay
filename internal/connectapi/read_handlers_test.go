package connectapi

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/TabbyML/protobay/internal/digest"
)

const (
	baseProto = "syntax = \"proto3\";\npackage base.v1;\n"
	appProto  = "syntax = \"proto3\";\npackage app.v1;\nimport \"base/v1/base.proto\";\n"
)

// readFixture holds a server with public alice/base, public alice/app (imports
// base) and private alice/secret, each with one commit.
type readFixture struct {
	*registryServer
	base, app, secret *modulev1.Commit
}

func newReadFixture(t *testing.T) *readFixture {
	t.Helper()
	ctx := context.Background()
	s := newRegistryServer(t)
	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)
	uploads := modulev1connect.NewUploadServiceClient(s.client, s.url)
	create := func(name string, vis modulev1.ModuleVisibility) {
		t.Helper()
		if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
			OwnerRef: ownerNameRef("alice"), Name: name, Visibility: vis,
		}}}, s.alice)); err != nil {
			t.Fatalf("CreateModules(%s): %v", name, err)
		}
	}
	upload := func(module string, files []*modulev1.File, deps ...string) *modulev1.Commit {
		t.Helper()
		resp, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
			Contents:     []*modulev1.UploadRequest_Content{{ModuleRef: moduleNameRef("alice", module), Files: files}},
			DepCommitIds: deps,
		}, s.alice))
		if err != nil {
			t.Fatalf("Upload(%s): %v", module, err)
		}
		return resp.Msg.GetCommits()[0]
	}
	create("base", modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC)
	create("app", modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC)
	create("secret", modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE)
	f := &readFixture{registryServer: s}
	f.base = upload("base", []*modulev1.File{
		{Path: "base/v1/base.proto", Content: []byte(baseProto)},
		{Path: "LICENSE", Content: []byte("MIT\n")},
		{Path: "README.md", Content: []byte("# base\n")},
	})
	f.app = upload("app", []*modulev1.File{{Path: "app/v1/app.proto", Content: []byte(appProto)}}, f.base.GetId())
	f.secret = upload("secret", []*modulev1.File{{Path: "s/s.proto", Content: []byte("syntax = \"proto3\";\n")}})
	return f
}

func resourceNameRef(owner, module, child string, isLabel bool) *modulev1.ResourceRef {
	name := &modulev1.ResourceRef_Name{Owner: owner, Module: module}
	switch {
	case child == "":
	case isLabel:
		name.Child = &modulev1.ResourceRef_Name_LabelName{LabelName: child}
	default:
		name.Child = &modulev1.ResourceRef_Name_Ref{Ref: child}
	}
	return &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Name_{Name: name}}
}

func resourceIDRef(id string) *modulev1.ResourceRef {
	return &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Id{Id: id}}
}

func labelNameRef(owner, module, label string) *modulev1.LabelRef {
	return &modulev1.LabelRef{Value: &modulev1.LabelRef_Name_{Name: &modulev1.LabelRef_Name{Owner: owner, Module: module, Label: label}}}
}

func dashedID(id string) string {
	return id[0:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

func TestResourceServiceResolution(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	resources := modulev1connect.NewResourceServiceClient(f.client, f.url)
	labels := modulev1connect.NewLabelServiceClient(f.client, f.url)

	mainLabel, err := labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("alice", "base", "main")}}, ""))
	if err != nil {
		t.Fatal(err)
	}
	labelID := mainLabel.Msg.GetLabels()[0].GetId()

	resp, err := resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{
		resourceIDRef(f.base.GetId()),
		resourceIDRef(labelID),
		resourceIDRef(f.base.GetModuleId()),
		resourceNameRef("alice", "base", "", false),
		resourceNameRef("alice", "base", "main", true),
		resourceNameRef("alice", "base", f.base.GetId(), false),
		resourceNameRef("alice", "base", dashedID(f.base.GetId()), false),
		resourceNameRef("alice", "base", strings.ToUpper(f.base.GetId()), false),
		resourceNameRef("alice", "base", "main", false),
	}}, ""))
	if err != nil {
		t.Fatalf("GetResources: %v", err)
	}
	rs := resp.Msg.GetResources()
	if rs[0].GetCommit().GetId() != f.base.GetId() || rs[1].GetLabel().GetId() != labelID || rs[2].GetModule().GetId() != f.base.GetModuleId() {
		t.Fatalf("id refs = %v", rs[:3])
	}
	if rs[3].GetModule().GetName() != "base" || rs[4].GetLabel().GetCommitId() != f.base.GetId() {
		t.Fatalf("name refs = %v", rs[3:5])
	}
	for _, r := range rs[5:8] {
		if r.GetCommit().GetId() != f.base.GetId() {
			t.Fatalf("ref commit = %v", r)
		}
	}
	if rs[8].GetLabel().GetName() != "main" {
		t.Fatalf("ref label = %v", rs[8])
	}

	// A commit of another module via ref falls back to label lookup => NotFound.
	_, err = resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{
		resourceNameRef("alice", "base", f.app.GetId(), false),
	}}, ""))
	wantCode(t, err, connect.CodeNotFound)
	_, err = resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceIDRef(f.secret.GetId())}}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("alice", "secret", "", false)}}, f.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	for _, token := range []string{f.alice, f.admin} {
		if _, err := resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("alice", "secret", "", false)}}, token)); err != nil {
			t.Fatalf("authorized private read: %v", err)
		}
	}
}

func TestCommitServiceGetAndList(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	commits := modulev1connect.NewCommitServiceClient(f.client, f.url)

	got, err := commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{
		resourceNameRef("alice", "app", "", false), resourceIDRef(f.base.GetId()),
	}}, ""))
	if err != nil {
		t.Fatalf("GetCommits: %v", err)
	}
	c := got.Msg.GetCommits()
	if c[0].GetId() != f.app.GetId() || c[1].GetId() != f.base.GetId() ||
		c[0].GetDigest().GetType() != modulev1.DigestType_DIGEST_TYPE_B5 || !slices.Equal(c[0].GetDigest().GetValue(), f.app.GetDigest().GetValue()) {
		t.Fatalf("GetCommits = %v", c)
	}

	list, err := commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{ResourceRef: resourceNameRef("alice", "base", "", false)}, ""))
	if err != nil || len(list.Msg.GetCommits()) != 1 || list.Msg.GetCommits()[0].GetId() != f.base.GetId() {
		t.Fatalf("ListCommits = %v, %v", list, err)
	}
	list, err = commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{
		ResourceRef: resourceNameRef("alice", "base", "", false), IdQuery: "ffffffffffffffff",
		Order: modulev1.ListCommitsRequest_ORDER_CREATE_TIME_ASC,
	}, ""))
	if err != nil || len(list.Msg.GetCommits()) != 0 {
		t.Fatalf("ListCommits id_query = %v, %v", list, err)
	}
	_, err = commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{ResourceRef: resourceNameRef("alice", "base", "", false), Order: 9}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{ResourceRef: resourceNameRef("alice", "base", "", false), PageToken: "!!"}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("alice", "secret", "", false)}}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{ResourceRef: resourceNameRef("alice", "secret", "", false)}, f.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("alice", "nope", "", false)}}, ""))
	wantCode(t, err, connect.CodeNotFound)
}

func TestGraphServiceGetGraph(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	graphs := modulev1connect.NewGraphServiceClient(f.client, f.url)

	resp, err := graphs.GetGraph(ctx, withToken(&modulev1.GetGraphRequest{ResourceRefs: []*modulev1.ResourceRef{
		resourceNameRef("alice", "app", "main", true),
	}}, ""))
	if err != nil {
		t.Fatalf("GetGraph: %v", err)
	}
	g := resp.Msg.GetGraph()
	if len(g.GetCommits()) != 2 || g.GetCommits()[0].GetId() != f.app.GetId() || g.GetCommits()[1].GetId() != f.base.GetId() {
		t.Fatalf("graph commits = %v", g.GetCommits())
	}
	if !slices.Equal(g.GetCommits()[1].GetDigest().GetValue(), f.base.GetDigest().GetValue()) {
		t.Fatal("graph digest mismatch")
	}
	if len(g.GetEdges()) != 1 || g.GetEdges()[0].GetFromNode().GetCommitId() != f.app.GetId() || g.GetEdges()[0].GetToNode().GetCommitId() != f.base.GetId() {
		t.Fatalf("graph edges = %v", g.GetEdges())
	}
	_, err = graphs.GetGraph(ctx, withToken(&modulev1.GetGraphRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("alice", "secret", "", false)}}, f.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = graphs.GetGraph(ctx, withToken(&modulev1.GetGraphRequest{}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
}

// TestGraphServiceGetGraphPrivateDep covers a public module depending on a
// private module: the private dep commit must not leak via GetGraph.
func TestGraphServiceGetGraphPrivateDep(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	modules := modulev1connect.NewModuleServiceClient(f.client, f.url)
	uploads := modulev1connect.NewUploadServiceClient(f.client, f.url)
	graphs := modulev1connect.NewGraphServiceClient(f.client, f.url)
	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("alice"), Name: "open", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}}, f.alice)); err != nil {
		t.Fatalf("CreateModules: %v", err)
	}
	up, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{ModuleRef: moduleNameRef("alice", "open"), Files: []*modulev1.File{
			{Path: "open/open.proto", Content: []byte("syntax = \"proto3\";\nimport \"s/s.proto\";\n")},
		}}},
		DepCommitIds: []string{f.secret.GetId()},
	}, f.alice))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	open := up.Msg.GetCommits()[0]
	req := func(token string) *connect.Request[modulev1.GetGraphRequest] {
		return withToken(&modulev1.GetGraphRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("alice", "open", "", false)}}, token)
	}

	_, err = graphs.GetGraph(ctx, req(""))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = graphs.GetGraph(ctx, req(f.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	for _, token := range []string{f.alice, f.admin} {
		resp, err := graphs.GetGraph(ctx, req(token))
		if err != nil {
			t.Fatalf("GetGraph: %v", err)
		}
		g := resp.Msg.GetGraph()
		if len(g.GetCommits()) != 2 || g.GetCommits()[0].GetId() != open.GetId() || g.GetCommits()[1].GetId() != f.secret.GetId() {
			t.Fatalf("graph commits = %v", g.GetCommits())
		}
		if len(g.GetEdges()) != 1 || g.GetEdges()[0].GetFromNode().GetCommitId() != open.GetId() || g.GetEdges()[0].GetToNode().GetCommitId() != f.secret.GetId() {
			t.Fatalf("graph edges = %v", g.GetEdges())
		}
	}
}

func TestDownloadServiceDownload(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	downloads := modulev1connect.NewDownloadServiceClient(f.client, f.url)

	paths := func(c *modulev1.DownloadResponse_Content) []string {
		var out []string
		for _, file := range c.GetFiles() {
			out = append(out, file.GetPath())
		}
		return out
	}
	resp, err := downloads.Download(ctx, withToken(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{
		{ResourceRef: resourceNameRef("alice", "base", "", false)},
		{ResourceRef: resourceNameRef("alice", "base", "", false), FileTypes: []modulev1.FileType{modulev1.FileType_FILE_TYPE_PROTO}},
		{ResourceRef: resourceNameRef("alice", "base", "", false), Paths: []string{"base"}},
		{ResourceRef: resourceNameRef("alice", "base", "", false), Paths: []string{"missing.proto", "LICENSE"}, PathsAllowNotExist: true},
	}}, ""))
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	cs := resp.Msg.GetContents()
	if got := paths(cs[0]); !slices.Equal(got, []string{"LICENSE", "README.md", "base/v1/base.proto"}) {
		t.Fatalf("all = %v", got)
	}
	if cs[0].GetCommit().GetId() != f.base.GetId() || string(cs[0].GetFiles()[2].GetContent()) != baseProto {
		t.Fatalf("content = %v", cs[0])
	}
	if got := paths(cs[1]); !slices.Equal(got, []string{"base/v1/base.proto"}) {
		t.Fatalf("proto only = %v", got)
	}
	if got := paths(cs[2]); !slices.Equal(got, []string{"base/v1/base.proto"}) {
		t.Fatalf("dir = %v", got)
	}
	if got := paths(cs[3]); !slices.Equal(got, []string{"LICENSE"}) {
		t.Fatalf("allow not exist = %v", got)
	}
	// Downloaded files re-digest to the commit's B5.
	var files []digest.File
	for _, file := range cs[0].GetFiles() {
		files = append(files, digest.File{Path: file.GetPath(), Content: file.GetContent()})
	}
	if b5, _ := digest.B5(files, nil); !slices.Equal(b5, f.base.GetDigest().GetValue()) {
		t.Fatal("downloaded B5 mismatch")
	}

	_, err = downloads.Download(ctx, withToken(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{
		{ResourceRef: resourceNameRef("alice", "base", "", false), Paths: []string{"missing.proto"}},
	}}, ""))
	wantCode(t, err, connect.CodeNotFound)
	_, err = downloads.Download(ctx, withToken(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{
		{ResourceRef: resourceNameRef("alice", "base", "", false), Paths: []string{"/abs"}},
	}}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = downloads.Download(ctx, withToken(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{
		{ResourceRef: resourceNameRef("alice", "secret", "", false)},
	}}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
}

func TestLabelServiceLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	labels := modulev1connect.NewLabelServiceClient(f.client, f.url)
	uploads := modulev1connect.NewUploadServiceClient(f.client, f.url)
	up, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("alice", "base"),
		Files:     []*modulev1.File{{Path: "base/v1/base.proto", Content: []byte(baseProto + "// v2\n")}},
	}}}, f.alice))
	if err != nil {
		t.Fatal(err)
	}
	v2 := up.Msg.GetCommits()[0]
	v1Ref := labelNameRef("alice", "base", "v1")

	created, err := labels.CreateOrUpdateLabels(ctx, withToken(&modulev1.CreateOrUpdateLabelsRequest{Values: []*modulev1.CreateOrUpdateLabelsRequest_Value{
		{LabelRef: v1Ref, CommitId: f.base.GetId()},
	}}, f.alice))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	l := created.Msg.GetLabels()[0]
	if l.GetName() != "v1" || l.GetCommitId() != f.base.GetId() || l.GetModuleId() != f.base.GetModuleId() || l.GetArchiveTime() != nil ||
		l.GetCommitCheckState().GetStatus() != modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED {
		t.Fatalf("created label = %v", l)
	}
	if _, err := labels.CreateOrUpdateLabels(ctx, withToken(&modulev1.CreateOrUpdateLabelsRequest{Values: []*modulev1.CreateOrUpdateLabelsRequest_Value{
		{LabelRef: &modulev1.LabelRef{Value: &modulev1.LabelRef_Id{Id: l.GetId()}}, CommitId: v2.GetId()},
	}}, f.alice)); err != nil {
		t.Fatalf("update: %v", err)
	}

	hist, err := labels.ListLabelHistory(ctx, withToken(&modulev1.ListLabelHistoryRequest{LabelRef: v1Ref}, ""))
	if err != nil || len(hist.Msg.GetValues()) != 2 || hist.Msg.GetValues()[0].GetCommit().GetId() != v2.GetId() {
		t.Fatalf("history desc = %v, %v", hist, err)
	}
	hist, err = labels.ListLabelHistory(ctx, withToken(&modulev1.ListLabelHistoryRequest{LabelRef: v1Ref, Order: modulev1.ListLabelHistoryRequest_ORDER_ASC, PageSize: 1}, ""))
	if err != nil || len(hist.Msg.GetValues()) != 1 || hist.Msg.GetValues()[0].GetCommit().GetId() != f.base.GetId() || hist.Msg.GetNextPageToken() == "" {
		t.Fatalf("history asc page = %v, %v", hist, err)
	}
	hist, err = labels.ListLabelHistory(ctx, withToken(&modulev1.ListLabelHistoryRequest{
		LabelRef: v1Ref, CommitCheckStatuses: []modulev1.CommitCheckStatus{modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_PENDING},
	}, ""))
	if err != nil || len(hist.Msg.GetValues()) != 0 {
		t.Fatalf("history pending filter = %v, %v", hist, err)
	}

	listNames := func(req *modulev1.ListLabelsRequest) []string {
		t.Helper()
		resp, err := labels.ListLabels(ctx, withToken(req, ""))
		if err != nil {
			t.Fatalf("ListLabels: %v", err)
		}
		var names []string
		for _, l := range resp.Msg.GetLabels() {
			names = append(names, l.GetName())
		}
		return names
	}
	mod := resourceNameRef("alice", "base", "", false)
	if got := listNames(&modulev1.ListLabelsRequest{ResourceRef: mod}); !slices.Equal(got, []string{"v1", "main"}) {
		t.Fatalf("labels desc = %v", got)
	}
	if got := listNames(&modulev1.ListLabelsRequest{ResourceRef: mod, Order: modulev1.ListLabelsRequest_ORDER_CREATE_TIME_ASC, NameQuery: "ai"}); !slices.Equal(got, []string{"main"}) {
		t.Fatalf("labels name query = %v", got)
	}
	if got := listNames(&modulev1.ListLabelsRequest{ResourceRef: mod, CommitCheckStatuses: []modulev1.CommitCheckStatus{modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED}}); len(got) != 2 {
		t.Fatalf("labels disabled filter = %v", got)
	}
	_, err = labels.ListLabels(ctx, withToken(&modulev1.ListLabelsRequest{ResourceRef: mod, CommitCheckStatuses: []modulev1.CommitCheckStatus{modulev1.CommitCheckStatus_COMMIT_CHECK_STATUS_REJECTED}}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = labels.ListLabels(ctx, withToken(&modulev1.ListLabelsRequest{ResourceRef: mod, Order: 9}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)

	// Archive / unarchive.
	_, err = labels.ArchiveLabels(ctx, withToken(&modulev1.ArchiveLabelsRequest{LabelRefs: []*modulev1.LabelRef{v1Ref}}, f.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	if _, err := labels.ArchiveLabels(ctx, withToken(&modulev1.ArchiveLabelsRequest{LabelRefs: []*modulev1.LabelRef{v1Ref}}, f.alice)); err != nil {
		t.Fatalf("archive: %v", err)
	}
	if got := listNames(&modulev1.ListLabelsRequest{ResourceRef: mod}); !slices.Equal(got, []string{"main"}) {
		t.Fatalf("unarchived = %v", got)
	}
	if got := listNames(&modulev1.ListLabelsRequest{ResourceRef: mod, ArchiveFilter: modulev1.ListLabelsRequest_ARCHIVE_FILTER_ARCHIVED_ONLY}); !slices.Equal(got, []string{"v1"}) {
		t.Fatalf("archived = %v", got)
	}
	archived, err := labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{v1Ref}}, ""))
	if err != nil || archived.Msg.GetLabels()[0].GetArchiveTime() == nil {
		t.Fatalf("archived label = %v, %v", archived, err)
	}
	if _, err := labels.UnarchiveLabels(ctx, withToken(&modulev1.UnarchiveLabelsRequest{LabelRefs: []*modulev1.LabelRef{v1Ref}}, f.admin)); err != nil {
		t.Fatalf("admin unarchive: %v", err)
	}
	if got := listNames(&modulev1.ListLabelsRequest{ResourceRef: mod, ArchiveFilter: modulev1.ListLabelsRequest_ARCHIVE_FILTER_ALL}); len(got) != 2 {
		t.Fatalf("all = %v", got)
	}

	// Write authz and validation.
	_, err = labels.CreateOrUpdateLabels(ctx, withToken(&modulev1.CreateOrUpdateLabelsRequest{Values: []*modulev1.CreateOrUpdateLabelsRequest_Value{
		{LabelRef: v1Ref, CommitId: f.base.GetId()},
	}}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = labels.CreateOrUpdateLabels(ctx, withToken(&modulev1.CreateOrUpdateLabelsRequest{Values: []*modulev1.CreateOrUpdateLabelsRequest_Value{
		{LabelRef: v1Ref, CommitId: f.base.GetId()},
	}}, f.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = labels.CreateOrUpdateLabels(ctx, withToken(&modulev1.CreateOrUpdateLabelsRequest{Values: []*modulev1.CreateOrUpdateLabelsRequest_Value{
		{LabelRef: v1Ref, CommitId: f.app.GetId()},
	}}, f.alice))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("alice", "secret", "main")}}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("alice", "base", "nope")}}, ""))
	wantCode(t, err, connect.CodeNotFound)
}

func TestLabelServiceListOrder(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	labels := modulev1connect.NewLabelServiceClient(f.client, f.url)
	uploads := modulev1connect.NewUploadServiceClient(f.client, f.url)

	v2Resp, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("alice", "base"),
			Files:     []*modulev1.File{{Path: "base/v1/base.proto", Content: []byte(baseProto + "message Extra {}\n")}},
		}},
	}, f.alice))
	if err != nil {
		t.Fatalf("upload v2: %v", err)
	}
	v2ID := v2Resp.Msg.GetCommits()[0].GetId()
	modID := f.base.GetModuleId()
	aliceUser, err := f.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}

	// "main" already exists with create_time <= now.
	// Create "beta" at +10s, "gamma" at +20s, then move "main" back to f.base at +30s:
	//   create_time ASC:  main, beta, gamma
	//   create_time DESC: gamma, beta, main
	//   update_time ASC:  beta, gamma, main
	//   update_time DESC: main, gamma, beta
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := f.meta.UpsertLabel(ctx, modID, "beta", f.base.GetId(), aliceUser.ID, t0.Add(10*time.Second)); err != nil {
		t.Fatalf("upsert beta: %v", err)
	}
	if _, err := f.meta.UpsertLabel(ctx, modID, "gamma", v2ID, aliceUser.ID, t0.Add(20*time.Second)); err != nil {
		t.Fatalf("upsert gamma: %v", err)
	}
	if _, err := f.meta.UpsertLabel(ctx, modID, "main", f.base.GetId(), aliceUser.ID, t0.Add(30*time.Second)); err != nil {
		t.Fatalf("move main: %v", err)
	}

	mod := resourceNameRef("alice", "base", "", false)
	for _, tc := range []struct {
		name  string
		order modulev1.ListLabelsRequest_Order
		want  []string
	}{
		{"unspecified", modulev1.ListLabelsRequest_ORDER_UNSPECIFIED, []string{"gamma", "beta", "main"}},
		{"create_time_desc", modulev1.ListLabelsRequest_ORDER_CREATE_TIME_DESC, []string{"gamma", "beta", "main"}},
		{"create_time_asc", modulev1.ListLabelsRequest_ORDER_CREATE_TIME_ASC, []string{"main", "beta", "gamma"}},
		{"update_time_desc", modulev1.ListLabelsRequest_ORDER_UPDATE_TIME_DESC, []string{"main", "gamma", "beta"}},
		{"update_time_asc", modulev1.ListLabelsRequest_ORDER_UPDATE_TIME_ASC, []string{"beta", "gamma", "main"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := labels.ListLabels(ctx, withToken(&modulev1.ListLabelsRequest{
				ResourceRef: mod,
				Order:       tc.order,
			}, ""))
			if err != nil {
				t.Fatalf("ListLabels(%s): %v", tc.name, err)
			}
			var got []string
			for _, l := range resp.Msg.GetLabels() {
				got = append(got, l.GetName())
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ListLabels(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}

	_, err = labels.ListLabels(ctx, withToken(&modulev1.ListLabelsRequest{ResourceRef: mod, Order: 9}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
}
