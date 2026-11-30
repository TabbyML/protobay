package connectapi

import (
	"context"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

func orgNameRef(name string) *ownerv1.OrganizationRef {
	return &ownerv1.OrganizationRef{Value: &ownerv1.OrganizationRef_Name{Name: name}}
}

func TestOrganizationService(t *testing.T) {
	ctx := context.Background()
	s := newRegistryServer(t)
	orgs := ownerv1connect.NewOrganizationServiceClient(s.client, s.url)
	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)

	create := func(token string, values ...*ownerv1.CreateOrganizationsRequest_Value) (*connect.Response[ownerv1.CreateOrganizationsResponse], error) {
		return orgs.CreateOrganizations(ctx, withToken(&ownerv1.CreateOrganizationsRequest{Values: values}, token))
	}

	_, err := create("", &ownerv1.CreateOrganizationsRequest_Value{Name: "acme"})
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = create(s.alice, &ownerv1.CreateOrganizationsRequest_Value{Name: "acme", Url: "https://acme.example.com"})
	wantCode(t, err, connect.CodeInvalidArgument)
	private := ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_PRIVATE
	public := ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_PUBLIC
	_, err = create(s.alice, &ownerv1.CreateOrganizationsRequest_Value{Name: "acme", Visibility: &private})
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = create(s.alice, &ownerv1.CreateOrganizationsRequest_Value{Name: "acme",
		VerificationStatus: ownerv1.OrganizationVerificationStatus_ORGANIZATION_VERIFICATION_STATUS_OFFICIAL})
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = create(s.alice, &ownerv1.CreateOrganizationsRequest_Value{Name: "api"})
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = create(s.alice, &ownerv1.CreateOrganizationsRequest_Value{Name: "bob"})
	wantCode(t, err, connect.CodeAlreadyExists)

	created, err := create(s.alice, &ownerv1.CreateOrganizationsRequest_Value{Name: "acme", Description: "ACME",
		Visibility: &public})
	if err != nil {
		t.Fatalf("CreateOrganizations: %v", err)
	}
	acme := created.Msg.GetOrganizations()[0]
	if acme.GetName() != "acme" || acme.GetDescription() != "ACME" || len(acme.GetId()) != 32 ||
		acme.GetCreateTime() == nil || acme.GetUrl() != "" ||
		acme.GetVisibility() != ownerv1.OrganizationVisibility_ORGANIZATION_VISIBILITY_PUBLIC ||
		acme.GetVerificationStatus() != ownerv1.OrganizationVerificationStatus_ORGANIZATION_VERIFICATION_STATUS_UNVERIFIED {
		t.Fatalf("created org = %v", acme)
	}
	if _, err := create(s.bob, &ownerv1.CreateOrganizationsRequest_Value{Name: "bobcorp"}); err != nil {
		t.Fatal(err)
	}

	// Get by name and id; a user name is NotFound.
	got, err := orgs.GetOrganizations(ctx, withToken(&ownerv1.GetOrganizationsRequest{OrganizationRefs: []*ownerv1.OrganizationRef{
		orgNameRef("acme"), {Value: &ownerv1.OrganizationRef_Id{Id: acme.GetId()}},
	}}, ""))
	if err != nil || len(got.Msg.GetOrganizations()) != 2 || got.Msg.GetOrganizations()[1].GetName() != "acme" {
		t.Fatalf("GetOrganizations = %v, %v", got, err)
	}
	_, err = orgs.GetOrganizations(ctx, withToken(&ownerv1.GetOrganizationsRequest{OrganizationRefs: []*ownerv1.OrganizationRef{orgNameRef("alice")}}, ""))
	wantCode(t, err, connect.CodeNotFound)

	// List: all (default order create_time desc), by user, by name query, unsupported order.
	list, err := orgs.ListOrganizations(ctx, withToken(&ownerv1.ListOrganizationsRequest{}, ""))
	if err != nil || len(list.Msg.GetOrganizations()) != 2 || list.Msg.GetOrganizations()[0].GetName() != "bobcorp" {
		t.Fatalf("ListOrganizations = %v, %v", list, err)
	}
	list, err = orgs.ListOrganizations(ctx, withToken(&ownerv1.ListOrganizationsRequest{
		UserRefs: []*ownerv1.UserRef{{Value: &ownerv1.UserRef_Name{Name: "alice"}}},
	}, ""))
	if err != nil || len(list.Msg.GetOrganizations()) != 1 || list.Msg.GetOrganizations()[0].GetName() != "acme" {
		t.Fatalf("ListOrganizations(alice) = %v, %v", list, err)
	}
	list, err = orgs.ListOrganizations(ctx, withToken(&ownerv1.ListOrganizationsRequest{
		NameQuery: "BOB", Order: ownerv1.ListOrganizationsRequest_ORDER_CREATE_TIME_ASC,
	}, ""))
	if err != nil || len(list.Msg.GetOrganizations()) != 1 || list.Msg.GetOrganizations()[0].GetName() != "bobcorp" {
		t.Fatalf("ListOrganizations(name_query) = %v, %v", list, err)
	}
	list, err = orgs.ListOrganizations(ctx, withToken(&ownerv1.ListOrganizationsRequest{PageSize: 1}, ""))
	if err != nil || len(list.Msg.GetOrganizations()) != 1 || list.Msg.GetNextPageToken() == "" {
		t.Fatalf("ListOrganizations(page_size=1) = %v, %v", list, err)
	}
	_, err = orgs.ListOrganizations(ctx, withToken(&ownerv1.ListOrganizationsRequest{
		Order: ownerv1.ListOrganizationsRequest_ORDER_NAME_ASC,
	}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)

	// Update: description only; requires org owner.
	desc := "updated"
	updateReq := &ownerv1.UpdateOrganizationsRequest{Values: []*ownerv1.UpdateOrganizationsRequest_Value{{
		OrganizationRef: orgNameRef("acme"), Description: &desc,
	}}}
	_, err = orgs.UpdateOrganizations(ctx, withToken(updateReq, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	updated, err := orgs.UpdateOrganizations(ctx, withToken(updateReq, s.alice))
	if err != nil || updated.Msg.GetOrganizations()[0].GetDescription() != "updated" {
		t.Fatalf("UpdateOrganizations = %v, %v", updated, err)
	}
	badURL := "https://x.example.com"
	_, err = orgs.UpdateOrganizations(ctx, withToken(&ownerv1.UpdateOrganizationsRequest{Values: []*ownerv1.UpdateOrganizationsRequest_Value{{
		OrganizationRef: orgNameRef("acme"), Url: &badURL,
	}}}, s.alice))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = orgs.UpdateOrganizations(ctx, withToken(&ownerv1.UpdateOrganizationsRequest{Values: []*ownerv1.UpdateOrganizationsRequest_Value{{
		OrganizationRef: orgNameRef("acme"), Visibility: &private,
	}}}, s.alice))
	wantCode(t, err, connect.CodeInvalidArgument)

	// Delete: blocked while the org owns modules.
	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("acme"), Name: "infra",
	}}}, s.alice)); err != nil {
		t.Fatalf("org owner CreateModules: %v", err)
	}
	deleteReq := &ownerv1.DeleteOrganizationsRequest{OrganizationRefs: []*ownerv1.OrganizationRef{orgNameRef("acme")}}
	_, err = orgs.DeleteOrganizations(ctx, withToken(deleteReq, s.alice))
	wantCode(t, err, connect.CodeFailedPrecondition)
	_, err = orgs.DeleteOrganizations(ctx, withToken(deleteReq, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	if _, err := modules.DeleteModules(ctx, withToken(&modulev1.DeleteModulesRequest{ModuleRefs: []*modulev1.ModuleRef{
		moduleNameRef("acme", "infra"),
	}}, s.alice)); err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.DeleteOrganizations(ctx, withToken(deleteReq, s.alice)); err != nil {
		t.Fatalf("DeleteOrganizations: %v", err)
	}
	_, err = orgs.GetOrganizations(ctx, withToken(&ownerv1.GetOrganizationsRequest{OrganizationRefs: []*ownerv1.OrganizationRef{orgNameRef("acme")}}, ""))
	wantCode(t, err, connect.CodeNotFound)

	_, err = orgs.GetOrganizationSettings(ctx, withToken(&ownerv1.GetOrganizationSettingsRequest{}, s.alice))
	wantCode(t, err, connect.CodeUnimplemented)
}

func TestOrganizationMemberUpload(t *testing.T) {
	ctx := context.Background()
	s := newRegistryServer(t)
	orgs := ownerv1connect.NewOrganizationServiceClient(s.client, s.url)
	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)
	uploads := modulev1connect.NewUploadServiceClient(s.client, s.url)

	if _, err := orgs.CreateOrganizations(ctx, withToken(&ownerv1.CreateOrganizationsRequest{
		Values: []*ownerv1.CreateOrganizationsRequest_Value{{Name: "acme"}},
	}, s.alice)); err != nil {
		t.Fatal(err)
	}
	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("acme"), Name: "petapis", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE,
	}}}, s.alice)); err != nil {
		t.Fatal(err)
	}
	uploadReq := &modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("acme", "petapis"),
		Files:     []*modulev1.File{{Path: "pet/v1/pet.proto", Content: []byte("syntax = \"proto3\";\npackage pet.v1;\n")}},
	}}}
	getReq := &modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("acme", "petapis")}}

	_, err := uploads.Upload(ctx, withToken(uploadReq, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = modules.GetModules(ctx, withToken(getReq, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)

	if _, err := registry.AdminPutOrgMember(ctx, s.meta, "acme", "bob", storage.OrgRoleMember); err != nil {
		t.Fatal(err)
	}
	if _, err := modules.GetModules(ctx, withToken(getReq, s.bob)); err != nil {
		t.Fatalf("member GetModules: %v", err)
	}
	up, err := uploads.Upload(ctx, withToken(uploadReq, s.bob))
	if err != nil {
		t.Fatalf("member Upload: %v", err)
	}
	if len(up.Msg.GetCommits()) != 1 {
		t.Fatalf("Upload commits = %v", up.Msg.GetCommits())
	}

	if err := registry.AdminRemoveOrgMember(ctx, s.meta, "acme", "bob"); err != nil {
		t.Fatal(err)
	}
	_, err = uploads.Upload(ctx, withToken(uploadReq, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
}
