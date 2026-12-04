package connectapi

import (
	"fmt"

	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
)

// v1beta1DigestType validates a request digest_type; UNSPECIFIED means B5 (§4.5).
func v1beta1DigestType(t modulev1beta1.DigestType) (modulev1beta1.DigestType, error) {
	switch t {
	case modulev1beta1.DigestType_DIGEST_TYPE_UNSPECIFIED, modulev1beta1.DigestType_DIGEST_TYPE_B5:
		return modulev1beta1.DigestType_DIGEST_TYPE_B5, nil
	case modulev1beta1.DigestType_DIGEST_TYPE_B4:
		return modulev1beta1.DigestType_DIGEST_TYPE_B4, nil
	default:
		return 0, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported digest type %d", t))
	}
}

// v1beta1CommitToProto renders a commit with the stored digest of type t (B4 or B5).
func v1beta1CommitToProto(c storage.Commit, t modulev1beta1.DigestType) *modulev1beta1.Commit {
	d := &modulev1beta1.Digest{Type: modulev1beta1.DigestType_DIGEST_TYPE_B5, Value: c.B5Digest}
	if t == modulev1beta1.DigestType_DIGEST_TYPE_B4 {
		d = &modulev1beta1.Digest{Type: modulev1beta1.DigestType_DIGEST_TYPE_B4, Value: c.B4Digest}
	}
	return &modulev1beta1.Commit{
		Id:               c.ID,
		CreateTime:       timeToProto(c.CreateTime),
		OwnerId:          c.OwnerID,
		ModuleId:         c.ModuleID,
		Digest:           d,
		CreatedByUserId:  c.CreatedByUserID,
		SourceControlUrl: c.SourceControlURL,
	}
}

func v1beta1CommitsToProto(commits []storage.Commit, t modulev1beta1.DigestType) []*modulev1beta1.Commit {
	out := make([]*modulev1beta1.Commit, len(commits))
	for i, c := range commits {
		out[i] = v1beta1CommitToProto(c, t)
	}
	return out
}

// v1beta1ExternalCommitToProto renders a cached external commit with its B5 digest.
func v1beta1ExternalCommitToProto(c storage.ExternalCommit) *modulev1beta1.Commit {
	return &modulev1beta1.Commit{
		Id:         c.CommitID,
		CreateTime: timeToProto(c.CreateTime),
		OwnerId:    c.OwnerID,
		ModuleId:   c.ModuleID,
		Digest:     &modulev1beta1.Digest{Type: modulev1beta1.DigestType_DIGEST_TYPE_B5, Value: c.B5Digest},
	}
}

func v1beta1ScopedLabelRefsFromProto(refs []*modulev1beta1.ScopedLabelRef) []registry.LabelRefInput {
	out := make([]registry.LabelRefInput, len(refs))
	for i, ref := range refs {
		if ref.HasId() {
			out[i] = registry.LabelRefInput{ID: ref.GetId()}
		} else {
			out[i] = registry.LabelRefInput{Name: ref.GetName()}
		}
	}
	return out
}

func v1beta1ModuleRefFromProto(ref *modulev1beta1.ModuleRef) registry.ModuleRefInput {
	if ref == nil {
		return registry.ModuleRefInput{}
	}
	if ref.HasId() {
		return registry.ModuleRefInput{ID: ref.GetId()}
	}
	name := ref.GetName()
	return registry.ModuleRefInput{Owner: name.GetOwner(), Module: name.GetModule()}
}

func v1beta1ModuleRefsFromProto(refs []*modulev1beta1.ModuleRef) []registry.ModuleRefInput {
	out := make([]registry.ModuleRefInput, len(refs))
	for i, ref := range refs {
		out[i] = v1beta1ModuleRefFromProto(ref)
	}
	return out
}

func v1beta1ModuleToProto(m storage.Module) *modulev1beta1.Module {
	return &modulev1beta1.Module{
		Id:               m.ID,
		CreateTime:       timeToProto(m.CreateTime),
		UpdateTime:       timeToProto(m.UpdateTime),
		Name:             m.Name,
		OwnerId:          m.OwnerID,
		Visibility:       modulev1beta1.ModuleVisibility(m.Visibility),
		State:            modulev1beta1.ModuleState(m.State),
		Description:      m.Description,
		Url:              m.URL,
		DefaultLabelName: m.DefaultLabelName,
	}
}

func v1beta1ModulesToProto(mods []storage.Module) []*modulev1beta1.Module {
	out := make([]*modulev1beta1.Module, len(mods))
	for i, m := range mods {
		out[i] = v1beta1ModuleToProto(m)
	}
	return out
}

func v1beta1ResourceRefFromProto(ref *modulev1beta1.ResourceRef) registry.ResourceRefInput {
	if ref == nil {
		return registry.ResourceRefInput{}
	}
	if ref.HasId() {
		return registry.ResourceRefInput{ID: ref.GetId()}
	}
	name := ref.GetName()
	return registry.ResourceRefInput{
		Owner:     name.GetOwner(),
		Module:    name.GetModule(),
		LabelName: name.GetLabelName(),
		Ref:       name.GetRef(),
	}
}

func v1beta1ResourceRefsFromProto(refs []*modulev1beta1.ResourceRef) []registry.ResourceRefInput {
	out := make([]registry.ResourceRefInput, len(refs))
	for i, ref := range refs {
		out[i] = v1beta1ResourceRefFromProto(ref)
	}
	return out
}

func v1beta1LabelRefFromProto(ref *modulev1beta1.LabelRef) registry.ModuleLabelRefInput {
	if ref == nil {
		return registry.ModuleLabelRefInput{}
	}
	if ref.HasId() {
		return registry.ModuleLabelRefInput{ID: ref.GetId()}
	}
	name := ref.GetName()
	return registry.ModuleLabelRefInput{Owner: name.GetOwner(), Module: name.GetModule(), Label: name.GetLabel()}
}

func v1beta1LabelRefsFromProto(refs []*modulev1beta1.LabelRef) []registry.ModuleLabelRefInput {
	out := make([]registry.ModuleLabelRefInput, len(refs))
	for i, ref := range refs {
		out[i] = v1beta1LabelRefFromProto(ref)
	}
	return out
}

func v1beta1LabelToProto(l storage.Label) *modulev1beta1.Label {
	out := &modulev1beta1.Label{
		Id:              l.ID,
		CreateTime:      timeToProto(l.CreateTime),
		UpdateTime:      timeToProto(l.UpdateTime),
		Name:            l.Name,
		OwnerId:         l.OwnerID,
		ModuleId:        l.ModuleID,
		CommitId:        l.CommitID,
		UpdatedByUserId: l.UpdatedByUserID,
		CommitCheckState: &modulev1beta1.CommitCheckState{
			Status:     modulev1beta1.CommitCheckStatus_COMMIT_CHECK_STATUS_DISABLED,
			UpdateTime: timeToProto(l.UpdateTime),
		},
	}
	if l.ArchiveTime != nil {
		out.ArchiveTime = timeToProto(*l.ArchiveTime)
	}
	return out
}

func v1beta1LabelsToProto(labels []storage.Label) []*modulev1beta1.Label {
	out := make([]*modulev1beta1.Label, len(labels))
	for i, l := range labels {
		out[i] = v1beta1LabelToProto(l)
	}
	return out
}

func v1beta1FilesToProto(files []digest.File) []*modulev1beta1.File {
	out := make([]*modulev1beta1.File, len(files))
	for i, f := range files {
		out[i] = &modulev1beta1.File{Path: f.Path, Content: f.Content}
	}
	return out
}
