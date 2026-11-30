package registry

import (
	"testing"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

func TestGetOwnersUserAndOrganization(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.admin, "acme", "weather", storage.VisibilityPublic)

	owners, err := f.svc.GetOwners(anonCtx(), []OwnerRefInput{{Name: "acme"}, {ID: f.alice.ID}, {Name: "BOB"}})
	if err != nil {
		t.Fatalf("GetOwners: %v", err)
	}
	if len(owners) != 3 {
		t.Fatalf("got %d owners", len(owners))
	}
	if owners[0].Name != "acme" || owners[0].Kind != storage.OwnerKindOrganization {
		t.Fatalf("owner[0] = %+v", owners[0])
	}
	if owners[1].ID != f.alice.ID || owners[1].Kind != storage.OwnerKindUser {
		t.Fatalf("owner[1] = %+v", owners[1])
	}
	if owners[2].ID != f.bob.ID {
		t.Fatalf("owner[2] = %+v", owners[2])
	}

	_, err = f.svc.GetOwners(anonCtx(), []OwnerRefInput{{Name: "nobody"}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.GetOwners(anonCtx(), []OwnerRefInput{{}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.GetOwners(anonCtx(), nil)
	assertErrIs(t, err, ErrInvalidArgument)
}
