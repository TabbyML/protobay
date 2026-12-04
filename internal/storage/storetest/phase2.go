package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func testOrgMembers(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	alice := mustCreateUser(t, s, "alice")
	bob := mustCreateUser(t, s, "bob")
	carol := mustCreateUser(t, s, "carol")
	org := mustCreateOrg(t, s, "acme", baseTime)
	org2 := mustCreateOrg(t, s, "beta", baseTime)

	ma := storage.OrgMember{OrgID: org.ID, UserID: alice.ID, Role: storage.OrgRoleOwner,
		CreateTime: baseTime, UpdateTime: baseTime}
	mb := storage.OrgMember{OrgID: org.ID, UserID: bob.ID, Role: storage.OrgRoleMember,
		CreateTime: baseTime.Add(time.Second), UpdateTime: baseTime.Add(time.Second)}
	mc := storage.OrgMember{OrgID: org.ID, UserID: carol.ID, Role: storage.OrgRoleViewer,
		CreateTime: baseTime.Add(2 * time.Second), UpdateTime: baseTime.Add(2 * time.Second)}
	ma2 := storage.OrgMember{OrgID: org2.ID, UserID: alice.ID, Role: storage.OrgRoleMember,
		CreateTime: baseTime.Add(3 * time.Second), UpdateTime: baseTime.Add(3 * time.Second)}
	for _, m := range []storage.OrgMember{ma, mb, mc, ma2} {
		if err := s.PutOrgMember(ctx, m); err != nil {
			t.Fatalf("PutOrgMember: %v", err)
		}
	}
	got, err := s.GetOrgMember(ctx, org.ID, bob.ID)
	if err != nil || got != mb {
		t.Fatalf("GetOrgMember = %+v, %v; want %+v", got, err, mb)
	}
	gotViewer, err := s.GetOrgMember(ctx, org.ID, carol.ID)
	if err != nil || gotViewer != mc {
		t.Fatalf("GetOrgMember(viewer) = %+v, %v; want %+v", gotViewer, err, mc)
	}

	// Re-putting updates role and update time but keeps create time.
	promoted := mb
	promoted.Role = storage.OrgRoleOwner
	promoted.CreateTime = baseTime.Add(time.Hour)
	promoted.UpdateTime = baseTime.Add(time.Hour)
	if err := s.PutOrgMember(ctx, promoted); err != nil {
		t.Fatalf("PutOrgMember update: %v", err)
	}
	got, err = s.GetOrgMember(ctx, org.ID, bob.ID)
	if err != nil || got.Role != storage.OrgRoleOwner || !got.CreateTime.Equal(mb.CreateTime) || !got.UpdateTime.Equal(promoted.UpdateTime) {
		t.Fatalf("after update = %+v, %v", got, err)
	}

	// Updating viewer -> member -> viewer preserves create time.
	carolUpd := mc
	carolUpd.Role = storage.OrgRoleMember
	carolUpd.CreateTime = baseTime.Add(2 * time.Hour)
	carolUpd.UpdateTime = baseTime.Add(2 * time.Hour)
	if err := s.PutOrgMember(ctx, carolUpd); err != nil {
		t.Fatalf("PutOrgMember viewer->member: %v", err)
	}
	gotViewer, err = s.GetOrgMember(ctx, org.ID, carol.ID)
	if err != nil || gotViewer.Role != storage.OrgRoleMember || !gotViewer.CreateTime.Equal(mc.CreateTime) || !gotViewer.UpdateTime.Equal(carolUpd.UpdateTime) {
		t.Fatalf("after viewer->member = %+v, %v", gotViewer, err)
	}
	carolDemote := mc
	carolDemote.Role = storage.OrgRoleViewer
	carolDemote.UpdateTime = baseTime.Add(3 * time.Hour)
	if err := s.PutOrgMember(ctx, carolDemote); err != nil {
		t.Fatalf("PutOrgMember member->viewer: %v", err)
	}
	gotViewer, err = s.GetOrgMember(ctx, org.ID, carol.ID)
	if err != nil || gotViewer.Role != storage.OrgRoleViewer || !gotViewer.CreateTime.Equal(mc.CreateTime) || !gotViewer.UpdateTime.Equal(carolDemote.UpdateTime) {
		t.Fatalf("after member->viewer = %+v, %v", gotViewer, err)
	}

	members, err := s.ListOrgMembers(ctx, org.ID)
	if err != nil || len(members) != 3 ||
		members[0].UserID != alice.ID ||
		members[1].UserID != bob.ID ||
		members[2].UserID != carol.ID || members[2].Role != storage.OrgRoleViewer {
		t.Fatalf("ListOrgMembers = %+v, %v", members, err)
	}
	carolMemberships, err := s.ListUserOrgMemberships(ctx, carol.ID)
	if err != nil || len(carolMemberships) != 1 || carolMemberships[0].OrgID != org.ID || carolMemberships[0].Role != storage.OrgRoleViewer {
		t.Fatalf("ListUserOrgMemberships(viewer) = %+v, %v", carolMemberships, err)
	}
	memberships, err := s.ListUserOrgMemberships(ctx, alice.ID)
	if err != nil || len(memberships) != 2 || memberships[0].OrgID != org.ID || memberships[1].OrgID != org2.ID {
		t.Fatalf("ListUserOrgMemberships = %+v, %v", memberships, err)
	}
	if none, err := s.ListOrgMembers(ctx, "missing"); err != nil || len(none) != 0 {
		t.Fatalf("ListOrgMembers(missing) = %+v, %v", none, err)
	}

	for _, bad := range []storage.OrgMember{
		{OrgID: alice.ID, UserID: bob.ID, Role: storage.OrgRoleMember}, // user is not an org
		{OrgID: org.ID, UserID: org2.ID, Role: storage.OrgRoleMember},  // org is not a user
		{OrgID: "missing", UserID: bob.ID, Role: storage.OrgRoleMember},
		{OrgID: org.ID, UserID: "missing", Role: storage.OrgRoleMember},
	} {
		if err := s.PutOrgMember(ctx, bad); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("PutOrgMember(%+v) err = %v, want ErrNotFound", bad, err)
		}
	}
	if _, err := s.GetOrgMember(ctx, org2.ID, bob.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOrgMember missing err = %v, want ErrNotFound", err)
	}

	if err := s.DeleteOrgMember(ctx, org.ID, bob.ID); err != nil {
		t.Fatalf("DeleteOrgMember: %v", err)
	}
	if err := s.DeleteOrgMember(ctx, org.ID, bob.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteOrgMember twice err = %v, want ErrNotFound", err)
	}
	if members, err := s.ListOrgMembers(ctx, org.ID); err != nil || len(members) != 2 {
		t.Fatalf("members after delete = %+v, %v", members, err)
	}
}

func testDeviceAuthorizations(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	d := storage.DeviceAuthorization{
		ID: storage.NewID(), DeviceCodeHash: hash32("device"), UserCode: "BCDFGHJK", ClientID: "buf",
		ClientName: "Buf CLI", Status: storage.DeviceAuthorizationPending,
		CreateTime: baseTime, ExpireTime: baseTime.Add(10 * time.Minute),
	}
	if err := s.CreateDeviceAuthorization(ctx, d); err != nil {
		t.Fatalf("CreateDeviceAuthorization: %v", err)
	}
	got, err := s.GetDeviceAuthorizationByDeviceCodeHash(ctx, d.DeviceCodeHash)
	if err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("by hash = %+v, %v; want %+v", got, err, d)
	}
	got, err = s.GetDeviceAuthorizationByUserCode(ctx, d.UserCode)
	if err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("by user code = %+v, %v; want %+v", got, err, d)
	}
	if _, err := s.GetDeviceAuthorizationByDeviceCodeHash(ctx, hash32("nope")); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("by hash missing err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, "ZZZZZZZZ"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("by user code missing err = %v, want ErrNotFound", err)
	}

	sameCode := d
	sameCode.ID = storage.NewID()
	sameCode.DeviceCodeHash = hash32("other")
	if err := s.CreateDeviceAuthorization(ctx, sameCode); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate user code err = %v, want ErrAlreadyExists", err)
	}
	sameHash := d
	sameHash.ID = storage.NewID()
	sameHash.UserCode = "LMNPQRST"
	if err := s.CreateDeviceAuthorization(ctx, sameHash); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate device code hash err = %v, want ErrAlreadyExists", err)
	}

	poll := baseTime.Add(time.Minute)
	upd := d
	upd.Status = storage.DeviceAuthorizationApproved
	upd.UserID = u.ID
	upd.LastPollTime = &poll
	upd.ClientName = "ignored" // only Status, UserID and LastPollTime are persisted
	if err := s.UpdateDeviceAuthorization(ctx, upd); err != nil {
		t.Fatalf("UpdateDeviceAuthorization: %v", err)
	}
	want := upd
	want.ClientName = d.ClientName
	got, err = s.GetDeviceAuthorizationByUserCode(ctx, d.UserCode)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after update = %+v, %v; want %+v", got, err, want)
	}
	if err := s.UpdateDeviceAuthorization(ctx, storage.DeviceAuthorization{ID: "missing",
		Status: storage.DeviceAuthorizationDenied}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("update missing err = %v, want ErrNotFound", err)
	}

	later := storage.DeviceAuthorization{
		ID: storage.NewID(), DeviceCodeHash: hash32("later"), UserCode: "VWXZBCDF", ClientID: "buf",
		Status: storage.DeviceAuthorizationPending, CreateTime: baseTime, ExpireTime: baseTime.Add(time.Hour),
	}
	if err := s.CreateDeviceAuthorization(ctx, later); err != nil {
		t.Fatal(err)
	}
	// expire_time == before is not expired.
	n, err := s.DeleteExpiredDeviceAuthorizations(ctx, d.ExpireTime)
	if err != nil || n != 0 {
		t.Fatalf("DeleteExpired(at expiry) = %d, %v; want 0", n, err)
	}
	n, err = s.DeleteExpiredDeviceAuthorizations(ctx, d.ExpireTime.Add(time.Microsecond))
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpired = %d, %v; want 1", n, err)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, d.UserCode); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expired row still present: %v", err)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, later.UserCode); err != nil {
		t.Fatalf("unexpired row deleted: %v", err)
	}
}

func testWithTxCommitAndNestedReuse(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.CreateUser(ctx, storage.User{ID: "u1", Username: "outer", CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
			return err
		}
		// Nested WithTx reuses the outer transaction and sees its writes.
		return tx.WithTx(ctx, func(inner storage.MetadataStore) error {
			if _, err := inner.GetUserByID(ctx, "u1"); err != nil {
				return err
			}
			return inner.CreateUser(ctx, storage.User{ID: "u2", Username: "inner", CreateTime: baseTime, UpdateTime: baseTime})
		})
	})
	if err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	for _, id := range []string{"u1", "u2"} {
		if _, err := s.GetUserByID(ctx, id); err != nil {
			t.Fatalf("user %s not committed: %v", id, err)
		}
	}
}

func testWithTxRollback(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	boom := errors.New("boom")
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.CreateUser(ctx, storage.User{ID: "u1", Username: "gone", CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("WithTx err = %v, want boom", err)
	}
	if _, err := s.GetUserByUsername(ctx, "gone"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("rolled-back user visible: %v", err)
	}
	if _, err := s.GetOwnerByID(ctx, "u1"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("rolled-back owner visible: %v", err)
	}
	// A sentinel from inside the transaction is returned unchanged.
	mustCreateUser(t, s, "taken")
	err = s.WithTx(ctx, func(tx storage.MetadataStore) error {
		return tx.CreateUser(ctx, storage.User{ID: "u3", Username: "TAKEN", CreateTime: baseTime, UpdateTime: baseTime})
	})
	if !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("WithTx sentinel err = %v, want ErrAlreadyExists", err)
	}
}

func testWithTxNestedErrorRollsBackOuter(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	boom := errors.New("boom")
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.CreateUser(ctx, storage.User{ID: "u1", Username: "outer", CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
			return err
		}
		return tx.WithTx(ctx, func(inner storage.MetadataStore) error {
			if err := inner.CreateUser(ctx, storage.User{ID: "u2", Username: "inner", CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
				return err
			}
			return boom
		})
	})
	if !errors.Is(err, boom) {
		t.Fatalf("WithTx err = %v, want boom", err)
	}
	for _, id := range []string{"u1", "u2"} {
		if _, err := s.GetUserByID(ctx, id); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("user %s visible after nested rollback: %v", id, err)
		}
	}
}

func testWithTxPanicRollsBack(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	func() {
		defer func() {
			if p := recover(); p != "boom" {
				t.Fatalf("recovered %v, want re-panicked \"boom\"", p)
			}
		}()
		_ = s.WithTx(ctx, func(tx storage.MetadataStore) error {
			if err := tx.CreateUser(ctx, storage.User{ID: "u1", Username: "panicky", CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
				t.Errorf("CreateUser: %v", err)
			}
			panic("boom")
		})
	}()
	if _, err := s.GetUserByID(ctx, "u1"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("user visible after panic rollback: %v", err)
	}
	// The store remains usable (the connection/lock was released).
	mustCreateUser(t, s, "after")
}

func testCloseInsideTxFails(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.Close(); err == nil {
			t.Error("Close inside WithTx succeeded")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("store unusable after Close inside tx: %v", err)
	}
}

func testPing(t *testing.T, s storage.MetadataStore) {
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}
