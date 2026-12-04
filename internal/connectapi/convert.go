package connectapi

import (
	"time"

	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// moduleRefFromProto converts a v1 ModuleRef; an unset ref yields an empty
// input that the registry rejects as InvalidArgument.
func moduleRefFromProto(ref *modulev1.ModuleRef) registry.ModuleRefInput {
	if ref == nil {
		return registry.ModuleRefInput{}
	}
	if ref.HasId() {
		return registry.ModuleRefInput{ID: ref.GetId()}
	}
	name := ref.GetName()
	return registry.ModuleRefInput{Owner: name.GetOwner(), Module: name.GetModule()}
}

func moduleRefsFromProto(refs []*modulev1.ModuleRef) []registry.ModuleRefInput {
	out := make([]registry.ModuleRefInput, len(refs))
	for i, ref := range refs {
		out[i] = moduleRefFromProto(ref)
	}
	return out
}

func ownerRefFromProto(ref *ownerv1.OwnerRef) registry.OwnerRefInput {
	if ref == nil {
		return registry.OwnerRefInput{}
	}
	if ref.HasId() {
		return registry.OwnerRefInput{ID: ref.GetId()}
	}
	return registry.OwnerRefInput{Name: ref.GetName()}
}

func ownerRefsFromProto(refs []*ownerv1.OwnerRef) []registry.OwnerRefInput {
	out := make([]registry.OwnerRefInput, len(refs))
	for i, ref := range refs {
		out[i] = ownerRefFromProto(ref)
	}
	return out
}

func scopedLabelRefsFromProto(refs []*modulev1.ScopedLabelRef) []registry.LabelRefInput {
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

// timeToProto returns nil for the zero time.
func timeToProto(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func moduleToProto(m storage.Module) *modulev1.Module {
	return &modulev1.Module{
		Id:               m.ID,
		CreateTime:       timeToProto(m.CreateTime),
		UpdateTime:       timeToProto(m.UpdateTime),
		Name:             m.Name,
		OwnerId:          m.OwnerID,
		Visibility:       modulev1.ModuleVisibility(m.Visibility),
		State:            modulev1.ModuleState(m.State),
		Description:      m.Description,
		Url:              m.URL,
		DefaultLabelName: m.DefaultLabelName,
	}
}

func modulesToProto(mods []storage.Module) []*modulev1.Module {
	out := make([]*modulev1.Module, len(mods))
	for i, m := range mods {
		out[i] = moduleToProto(m)
	}
	return out
}

// externalCommitToProto renders a cached external commit with its B5 digest.
func externalCommitToProto(c storage.ExternalCommit) *modulev1.Commit {
	return &modulev1.Commit{
		Id:         c.CommitID,
		CreateTime: timeToProto(c.CreateTime),
		OwnerId:    c.OwnerID,
		ModuleId:   c.ModuleID,
		Digest:     &modulev1.Digest{Type: modulev1.DigestType_DIGEST_TYPE_B5, Value: c.B5Digest},
	}
}

// commitToProto renders a commit with its B5 digest (v1 only supports B5).
func commitToProto(c storage.Commit) *modulev1.Commit {
	return &modulev1.Commit{
		Id:               c.ID,
		CreateTime:       timeToProto(c.CreateTime),
		OwnerId:          c.OwnerID,
		ModuleId:         c.ModuleID,
		Digest:           &modulev1.Digest{Type: modulev1.DigestType_DIGEST_TYPE_B5, Value: c.B5Digest},
		CreatedByUserId:  c.CreatedByUserID,
		SourceControlUrl: c.SourceControlURL,
	}
}

// organizationToProto renders an organization owner (url is never stored).
func organizationToProto(o storage.Owner) *ownerv1.Organization {
	return &ownerv1.Organization{
		Id:                 o.ID,
		CreateTime:         timeToProto(o.CreateTime),
		UpdateTime:         timeToProto(o.UpdateTime),
		Name:               o.Name,
		Description:        o.Description,
		VerificationStatus: ownerv1.OrganizationVerificationStatus_ORGANIZATION_VERIFICATION_STATUS_UNVERIFIED,
		Visibility:         ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_PUBLIC,
	}
}

func organizationsToProto(orgs []storage.Owner) []*ownerv1.Organization {
	out := make([]*ownerv1.Organization, len(orgs))
	for i, o := range orgs {
		out[i] = organizationToProto(o)
	}
	return out
}

func ownerToProto(o storage.Owner) *ownerv1.Owner {
	if o.Kind == storage.OwnerKindOrganization {
		return &ownerv1.Owner{Value: &ownerv1.Owner_Organization{Organization: organizationToProto(o)}}
	}
	return &ownerv1.Owner{Value: &ownerv1.Owner_User{User: &ownerv1.User{
		Id:                 o.ID,
		CreateTime:         timeToProto(o.CreateTime),
		UpdateTime:         timeToProto(o.UpdateTime),
		Name:               o.Name,
		Type:               ownerv1.UserType_USER_TYPE_STANDARD,
		State:              ownerv1.UserState_USER_STATE_ACTIVE,
		Description:        o.Description,
		VerificationStatus: ownerv1.UserVerificationStatus_USER_VERIFICATION_STATUS_UNVERIFIED,
	}}}
}
