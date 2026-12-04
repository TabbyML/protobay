package connectapi

import (
	"context"
	"slices"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/TabbyML/protobay/internal/digest"
)

func v1beta1ResourceNameRef(owner, module, child string, isLabel bool) *modulev1beta1.ResourceRef {
	name := &modulev1beta1.ResourceRef_Name{Owner: owner, Module: module}
	switch {
	case child == "":
	case isLabel:
		name.Child = &modulev1beta1.ResourceRef_Name_LabelName{LabelName: child}
	default:
		name.Child = &modulev1beta1.ResourceRef_Name_Ref{Ref: child}
	}
	return &modulev1beta1.ResourceRef{Value: &modulev1beta1.ResourceRef_Name_{Name: name}}
}

func v1beta1ModuleNameRef(owner, module string) *modulev1beta1.ModuleRef {
	return &modulev1beta1.ModuleRef{Value: &modulev1beta1.ModuleRef_Name_{Name: &modulev1beta1.ModuleRef_Name{Owner: owner, Module: module}}}
}

func v1beta1LabelNameRef(owner, module, label string) *modulev1beta1.LabelRef {
	return &modulev1beta1.LabelRef{Value: &modulev1beta1.LabelRef_Name_{Name: &modulev1beta1.LabelRef_Name{Owner: owner, Module: module, Label: label}}}
}

func TestV1Beta1GraphDigestsAndRegistry(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	graphs := modulev1beta1connect.NewGraphServiceClient(f.client, f.url)
	commits := modulev1beta1connect.NewCommitServiceClient(f.client, f.url)
	downloads := modulev1beta1connect.NewDownloadServiceClient(f.client, f.url)

	ref := &modulev1beta1.GetGraphRequest_ResourceRef{ResourceRef: v1beta1ResourceNameRef("alice", "app", "", false), Registry: "bsr.example.com"}
	b5, err := graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{ref}}, ""))
	if err != nil {
		t.Fatalf("GetGraph B5: %v", err)
	}
	g := b5.Msg.GetGraph()
	if len(g.GetCommits()) != 2 || g.GetCommits()[0].GetRegistry() != "bsr.example.com" || g.GetCommits()[0].GetCommit().GetId() != f.app.GetId() {
		t.Fatalf("graph commits = %v", g.GetCommits())
	}
	d := g.GetCommits()[0].GetCommit().GetDigest()
	if d.GetType() != modulev1beta1.DigestType_DIGEST_TYPE_B5 || !slices.Equal(d.GetValue(), f.app.GetDigest().GetValue()) {
		t.Fatalf("B5 digest = %v", d)
	}
	e := g.GetEdges()
	if len(e) != 1 || e[0].GetFromNode().GetCommitId() != f.app.GetId() || e[0].GetToNode().GetCommitId() != f.base.GetId() ||
		e[0].GetFromNode().GetRegistry() != "bsr.example.com" || e[0].GetToNode().GetRegistry() != "bsr.example.com" {
		t.Fatalf("edges = %v", e)
	}

	b4, err := graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{
		ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{ref}, DigestType: modulev1beta1.DigestType_DIGEST_TYPE_B4,
	}, ""))
	if err != nil {
		t.Fatalf("GetGraph B4: %v", err)
	}
	b4Digest := b4.Msg.GetGraph().GetCommits()[0].GetCommit().GetDigest()
	if b4Digest.GetType() != modulev1beta1.DigestType_DIGEST_TYPE_B4 || len(b4Digest.GetValue()) != 64 || slices.Equal(b4Digest.GetValue(), d.GetValue()) {
		t.Fatalf("B4 digest = %v", b4Digest)
	}

	// B4 from GetCommits matches a B4 recomputed over the v1beta1 download (files + buf.yaml + buf.lock).
	got, err := commits.GetCommits(ctx, withToken(&modulev1beta1.GetCommitsRequest{
		ResourceRefs: []*modulev1beta1.ResourceRef{v1beta1ResourceNameRef("alice", "app", f.app.GetId(), false)},
		DigestType:   modulev1beta1.DigestType_DIGEST_TYPE_B4,
	}, ""))
	if err != nil || !slices.Equal(got.Msg.GetCommits()[0].GetDigest().GetValue(), b4Digest.GetValue()) {
		t.Fatalf("GetCommits B4 = %v, %v", got, err)
	}
	dl, err := downloads.Download(ctx, withToken(&modulev1beta1.DownloadRequest{
		Values:     []*modulev1beta1.DownloadRequest_Value{{ResourceRef: v1beta1ResourceNameRef("alice", "app", "", false)}},
		DigestType: modulev1beta1.DigestType_DIGEST_TYPE_B4,
	}, ""))
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	content := dl.Msg.GetContents()[0]
	if content.GetV1BufYamlFile().GetPath() != "buf.yaml" || content.GetV1BufLockFile().GetPath() != "buf.lock" ||
		string(content.GetV1BufYamlFile().GetContent()) != "version: v1\nname: bsr.example.com/alice/app\ndeps:\n  - bsr.example.com/alice/base\n" {
		t.Fatalf("v1 files = %v", content)
	}
	var files []digest.File
	for _, file := range content.GetFiles() {
		files = append(files, digest.File{Path: file.GetPath(), Content: file.GetContent()})
	}
	recomputed, err := digest.B4(files,
		&digest.File{Path: "buf.yaml", Content: content.GetV1BufYamlFile().GetContent()},
		&digest.File{Path: "buf.lock", Content: content.GetV1BufLockFile().GetContent()})
	if err != nil || !slices.Equal(recomputed, b4Digest.GetValue()) || !slices.Equal(content.GetCommit().GetDigest().GetValue(), b4Digest.GetValue()) {
		t.Fatalf("recomputed B4 mismatch: %v", err)
	}
	baseDL, err := downloads.Download(ctx, withToken(&modulev1beta1.DownloadRequest{Values: []*modulev1beta1.DownloadRequest_Value{{
		ResourceRef: v1beta1ResourceNameRef("alice", "base", "", false), FileTypes: []modulev1beta1.FileType{modulev1beta1.FileType_FILE_TYPE_LICENSE},
	}}}, ""))
	if err != nil || len(baseDL.Msg.GetContents()[0].GetFiles()) != 1 || baseDL.Msg.GetContents()[0].GetV1BufLockFile() != nil {
		t.Fatalf("base license download = %v, %v", baseDL, err)
	}

	_, err = graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{
		{ResourceRef: v1beta1ResourceNameRef("alice", "app", "", false), Registry: "buf.build"},
	}}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{ref}, DigestType: 7}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{
		{ResourceRef: v1beta1ResourceNameRef("alice", "secret", "", false), Registry: "bsr.example.com"},
	}}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
}

func TestV1Beta1CommitResourceAndLabelServices(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	commits := modulev1beta1connect.NewCommitServiceClient(f.client, f.url)
	resources := modulev1beta1connect.NewResourceServiceClient(f.client, f.url)
	labels := modulev1beta1connect.NewLabelServiceClient(f.client, f.url)

	list, err := commits.ListCommits(ctx, withToken(&modulev1beta1.ListCommitsRequest{ResourceRef: v1beta1ResourceNameRef("alice", "base", "main", true)}, ""))
	if err != nil || len(list.Msg.GetCommits()) != 1 || list.Msg.GetCommits()[0].GetDigest().GetType() != modulev1beta1.DigestType_DIGEST_TYPE_B5 {
		t.Fatalf("ListCommits = %v, %v", list, err)
	}
	_, err = commits.ListCommits(ctx, withToken(&modulev1beta1.ListCommitsRequest{ResourceRef: v1beta1ResourceNameRef("alice", "secret", "", false)}, f.bob))
	wantCode(t, err, connect.CodePermissionDenied)

	res, err := resources.GetResources(ctx, withToken(&modulev1beta1.GetResourcesRequest{
		ResourceRefs: []*modulev1beta1.ResourceRef{
			v1beta1ResourceNameRef("alice", "base", "", false),
			v1beta1ResourceNameRef("alice", "base", "main", false),
			v1beta1ResourceNameRef("alice", "base", dashedID(f.base.GetId()), false),
		},
		DigestType: modulev1beta1.DigestType_DIGEST_TYPE_B4,
	}, ""))
	if err != nil {
		t.Fatalf("GetResources: %v", err)
	}
	rs := res.Msg.GetResources()
	if rs[0].GetModule().GetName() != "base" || rs[1].GetLabel().GetName() != "main" ||
		rs[2].GetCommit().GetId() != f.base.GetId() || rs[2].GetCommit().GetDigest().GetType() != modulev1beta1.DigestType_DIGEST_TYPE_B4 {
		t.Fatalf("resources = %v", rs)
	}
	_, err = resources.GetResources(ctx, withToken(&modulev1beta1.GetResourcesRequest{ResourceRefs: []*modulev1beta1.ResourceRef{
		v1beta1ResourceNameRef("alice", "base", f.app.GetId(), false),
	}}, ""))
	wantCode(t, err, connect.CodeNotFound)

	ref := v1beta1LabelNameRef("alice", "app", "v1")
	created, err := labels.CreateOrUpdateLabels(ctx, withToken(&modulev1beta1.CreateOrUpdateLabelsRequest{Values: []*modulev1beta1.CreateOrUpdateLabelsRequest_Value{
		{LabelRef: ref, CommitId: f.app.GetId()},
	}}, f.alice))
	if err != nil || created.Msg.GetLabels()[0].GetCommitId() != f.app.GetId() {
		t.Fatalf("create = %v, %v", created, err)
	}
	_, err = labels.CreateOrUpdateLabels(ctx, withToken(&modulev1beta1.CreateOrUpdateLabelsRequest{Values: []*modulev1beta1.CreateOrUpdateLabelsRequest_Value{
		{LabelRef: ref, CommitId: f.app.GetId()},
	}}, f.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	hist, err := labels.ListLabelHistory(ctx, withToken(&modulev1beta1.ListLabelHistoryRequest{LabelRef: ref, DigestType: modulev1beta1.DigestType_DIGEST_TYPE_B4}, ""))
	if err != nil || len(hist.Msg.GetValues()) != 1 || hist.Msg.GetValues()[0].GetCommit().GetDigest().GetType() != modulev1beta1.DigestType_DIGEST_TYPE_B4 {
		t.Fatalf("history = %v, %v", hist, err)
	}
	if _, err := labels.ArchiveLabels(ctx, withToken(&modulev1beta1.ArchiveLabelsRequest{LabelRefs: []*modulev1beta1.LabelRef{ref}}, f.alice)); err != nil {
		t.Fatalf("archive: %v", err)
	}
	ll, err := labels.ListLabels(ctx, withToken(&modulev1beta1.ListLabelsRequest{
		ResourceRef: v1beta1ResourceNameRef("alice", "app", "", false), ArchiveFilter: modulev1beta1.ListLabelsRequest_ARCHIVE_FILTER_ARCHIVED_ONLY,
	}, ""))
	if err != nil || len(ll.Msg.GetLabels()) != 1 || ll.Msg.GetLabels()[0].GetArchiveTime() == nil {
		t.Fatalf("archived labels = %v, %v", ll, err)
	}
	if _, err := labels.UnarchiveLabels(ctx, withToken(&modulev1beta1.UnarchiveLabelsRequest{LabelRefs: []*modulev1beta1.LabelRef{ref}}, f.alice)); err != nil {
		t.Fatalf("unarchive: %v", err)
	}
	gl, err := labels.GetLabels(ctx, withToken(&modulev1beta1.GetLabelsRequest{LabelRefs: []*modulev1beta1.LabelRef{ref}}, ""))
	if err != nil || gl.Msg.GetLabels()[0].GetArchiveTime() != nil {
		t.Fatalf("unarchived label = %v, %v", gl, err)
	}
}

func TestV1Beta1ModuleService(t *testing.T) {
	ctx := context.Background()
	s := newRegistryServer(t)
	modules := modulev1beta1connect.NewModuleServiceClient(s.client, s.url)

	created, err := modules.CreateModules(ctx, withToken(&modulev1beta1.CreateModulesRequest{Values: []*modulev1beta1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "alice"}}, Name: "weather",
		Visibility: modulev1beta1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE,
	}}}, s.alice))
	if err != nil {
		t.Fatalf("CreateModules: %v", err)
	}
	m := created.Msg.GetModules()[0]
	if m.GetName() != "weather" || m.GetVisibility() != modulev1beta1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE || m.GetDefaultLabelName() != "main" {
		t.Fatalf("created = %v", m)
	}
	_, err = modules.GetModules(ctx, withToken(&modulev1beta1.GetModulesRequest{ModuleRefs: []*modulev1beta1.ModuleRef{v1beta1ModuleNameRef("alice", "weather")}}, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	desc := "forecasts"
	updated, err := modules.UpdateModules(ctx, withToken(&modulev1beta1.UpdateModulesRequest{Values: []*modulev1beta1.UpdateModulesRequest_Value{{
		ModuleRef: v1beta1ModuleNameRef("alice", "weather"), Description: &desc,
		Visibility: modulev1beta1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC.Enum(),
	}}}, s.alice))
	if err != nil || updated.Msg.GetModules()[0].GetDescription() != desc ||
		updated.Msg.GetModules()[0].GetVisibility() != modulev1beta1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC {
		t.Fatalf("UpdateModules = %v, %v", updated, err)
	}
	got, err := modules.GetModules(ctx, withToken(&modulev1beta1.GetModulesRequest{ModuleRefs: []*modulev1beta1.ModuleRef{
		{Value: &modulev1beta1.ModuleRef_Id{Id: m.GetId()}},
	}}, ""))
	if err != nil || got.Msg.GetModules()[0].GetName() != "weather" {
		t.Fatalf("GetModules by id = %v, %v", got, err)
	}
	list, err := modules.ListModules(ctx, withToken(&modulev1beta1.ListModulesRequest{
		OwnerRefs: []*ownerv1.OwnerRef{{Value: &ownerv1.OwnerRef_Name{Name: "alice"}}},
	}, ""))
	if err != nil || len(list.Msg.GetModules()) != 1 {
		t.Fatalf("ListModules = %v, %v", list, err)
	}
	_, err = modules.ListModules(ctx, withToken(&modulev1beta1.ListModulesRequest{Order: 9}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = modules.DeleteModules(ctx, withToken(&modulev1beta1.DeleteModulesRequest{ModuleRefs: []*modulev1beta1.ModuleRef{v1beta1ModuleNameRef("alice", "weather")}}, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	if _, err := modules.DeleteModules(ctx, withToken(&modulev1beta1.DeleteModulesRequest{ModuleRefs: []*modulev1beta1.ModuleRef{v1beta1ModuleNameRef("alice", "weather")}}, s.alice)); err != nil {
		t.Fatalf("DeleteModules: %v", err)
	}
	_, err = modules.GetModules(ctx, withToken(&modulev1beta1.GetModulesRequest{ModuleRefs: []*modulev1beta1.ModuleRef{v1beta1ModuleNameRef("alice", "weather")}}, s.alice))
	wantCode(t, err, connect.CodeNotFound)
}

func TestV1Beta1LabelServiceListOrder(t *testing.T) {
	ctx := context.Background()
	f := newReadFixture(t)
	labels := modulev1beta1connect.NewLabelServiceClient(f.client, f.url)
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

	mod := v1beta1ResourceNameRef("alice", "base", "", false)
	for _, tc := range []struct {
		name  string
		order modulev1beta1.ListLabelsRequest_Order
		want  []string
	}{
		{"unspecified", modulev1beta1.ListLabelsRequest_ORDER_UNSPECIFIED, []string{"gamma", "beta", "main"}},
		{"create_time_desc", modulev1beta1.ListLabelsRequest_ORDER_CREATE_TIME_DESC, []string{"gamma", "beta", "main"}},
		{"create_time_asc", modulev1beta1.ListLabelsRequest_ORDER_CREATE_TIME_ASC, []string{"main", "beta", "gamma"}},
		{"update_time_desc", modulev1beta1.ListLabelsRequest_ORDER_UPDATE_TIME_DESC, []string{"main", "gamma", "beta"}},
		{"update_time_asc", modulev1beta1.ListLabelsRequest_ORDER_UPDATE_TIME_ASC, []string{"beta", "gamma", "main"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := labels.ListLabels(ctx, withToken(&modulev1beta1.ListLabelsRequest{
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

	_, err = labels.ListLabels(ctx, withToken(&modulev1beta1.ListLabelsRequest{ResourceRef: mod, Order: 9}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
}
