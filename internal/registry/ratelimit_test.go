package registry

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/writethrottle"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func assertRateLimited(t *testing.T, err error) *RateLimitError {
	t.Helper()
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("error = %v, want errors.Is(ErrRateLimited)", err)
	}
	var rle *RateLimitError
	if !errors.As(err, &rle) {
		t.Fatalf("error = %T, want *RateLimitError", err)
	}
	if rle.RetryAfter <= 0 {
		t.Fatalf("RetryAfter = %v, want > 0", rle.RetryAfter)
	}
	return rle
}

func TestWriteRateLimitPerUserAndReadsUnaffected(t *testing.T) {
	clock := newFakeClock()
	th := writethrottle.New(writethrottle.Config{
		Requests: 2,
		Window:   time.Minute,
		Now:      clock.Now,
	})
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		WriteThrottle:      th,
	})

	aliceCtx := ctxFor(f.alice)
	bobCtx := ctxFor(f.bob)

	// Unauthenticated writes fail with ErrUnauthenticated and do not consume quota.
	_, err := f.svc.CreateModules(anonCtx(), []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "m0"}})
	assertErrIs(t, err, ErrUnauthenticated)

	// Alice uses 2 writes: CreateModules + Upload.
	m := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	commits := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "weather", file("weather/v1/weather.proto", "syntax = \"proto3\";\npackage weather.v1;\n"))},
	})

	// Alice's 3rd write is refused with RateLimitError.
	clock.advance(10 * time.Second)
	_, err = f.svc.CreateModules(aliceCtx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "m2"}})
	rle := assertRateLimited(t, err)
	if rle.RetryAfter != 50*time.Second {
		t.Fatalf("RetryAfter = %v, want 50s", rle.RetryAfter)
	}

	// Alice's reads are completely unaffected while throttled.
	if _, err := f.svc.GetModules(aliceCtx, []ModuleRefInput{{ID: m.ID}}); err != nil {
		t.Fatalf("GetModules while throttled: %v", err)
	}
	if _, _, err := f.svc.ListModules(aliceCtx, ListModulesInput{}); err != nil {
		t.Fatalf("ListModules while throttled: %v", err)
	}
	if _, err := f.svc.GetLabels(aliceCtx, []ModuleLabelRefInput{{Owner: "alice", Module: "weather", Label: "main"}}); err != nil {
		t.Fatalf("GetLabels while throttled: %v", err)
	}
	if _, _, err := f.svc.ListLabels(aliceCtx, ListLabelsInput{Resource: ResourceRefInput{ID: m.ID}}); err != nil {
		t.Fatalf("ListLabels while throttled: %v", err)
	}
	if _, _, err := f.svc.ListLabelHistory(aliceCtx, ListLabelHistoryInput{Label: ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "main"}}); err != nil {
		t.Fatalf("ListLabelHistory while throttled: %v", err)
	}
	if _, err := f.svc.GetCommits(aliceCtx, []ResourceRefInput{{ID: commits[0].ID}}); err != nil {
		t.Fatalf("GetCommits while throttled: %v", err)
	}
	if _, _, err := f.svc.ListCommits(aliceCtx, ListCommitsInput{Resource: ResourceRefInput{ID: m.ID}}); err != nil {
		t.Fatalf("ListCommits while throttled: %v", err)
	}
	if _, err := f.svc.Download(aliceCtx, []DownloadInput{{Resource: ResourceRefInput{ID: commits[0].ID}}}); err != nil {
		t.Fatalf("Download while throttled: %v", err)
	}
	if _, err := f.svc.GetGraph(aliceCtx, []ResourceRefInput{{ID: commits[0].ID}}); err != nil {
		t.Fatalf("GetGraph while throttled: %v", err)
	}
	if _, err := f.svc.GetOwners(aliceCtx, []OwnerRefInput{{Name: "alice"}}); err != nil {
		t.Fatalf("GetOwners while throttled: %v", err)
	}

	// Bob is unaffected by Alice's exhaustion.
	if _, err := f.svc.CreateModules(bobCtx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "bob"}, Name: "bobmod"}}); err != nil {
		t.Fatalf("Bob CreateModules while Alice throttled: %v", err)
	}

	// Keyed by UserID, not username: same UserID with a different username is still throttled.
	renamedAliceCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		UserID:   f.alice.ID,
		Username: "alice-renamed",
	})
	_, err = f.svc.CreateModules(renamedAliceCtx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "m3"}})
	assertRateLimited(t, err)

	// After window expires, Alice can write again.
	clock.advance(50 * time.Second)
	if _, err := f.svc.CreateModules(aliceCtx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "after-window"}}); err != nil {
		t.Fatalf("Alice CreateModules after window reset: %v", err)
	}
}

func TestWriteRateLimitCoversAllMutatingMethods(t *testing.T) {
	clock := newFakeClock()
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
	})

	// Prepare fixtures without throttle first.
	m := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	commits := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "weather", file("weather/v1/weather.proto", "syntax = \"proto3\";\npackage weather.v1;\n"))},
	})
	if _, err := f.svc.CreateOrganizations(ctxFor(f.alice), []CreateOrganizationInput{{Name: "acme"}}); err != nil {
		t.Fatal(err)
	}

	// Now attach a throttle with limit 1 and exhaust Alice's single slot.
	th := writethrottle.New(writethrottle.Config{
		Requests: 1,
		Window:   time.Minute,
		Now:      clock.Now,
	})
	f.svc.opts.WriteThrottle = th
	if _, ok := th.Allow(f.alice.ID); !ok {
		t.Fatal("failed to consume initial slot")
	}

	aliceCtx := ctxFor(f.alice)
	desc := "updated"

	// Every mutating method must return RateLimitError.
	_, err := f.svc.Upload(aliceCtx, UploadInput{
		Contents: []UploadContent{content("alice", "weather", file("weather/v1/weather.proto", "syntax = \"proto3\";\npackage weather.v1;\n"))},
	})
	assertRateLimited(t, err)

	_, err = f.svc.CreateModules(aliceCtx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "newmod"}})
	assertRateLimited(t, err)

	_, err = f.svc.UpdateModules(aliceCtx, []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, Description: &desc}})
	assertRateLimited(t, err)

	err = f.svc.DeleteModules(aliceCtx, []ModuleRefInput{{ID: m.ID}})
	assertRateLimited(t, err)

	_, err = f.svc.CreateOrUpdateLabels(aliceCtx, []CreateOrUpdateLabelInput{{
		Label:    ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "v1"},
		CommitID: commits[0].ID,
	}})
	assertRateLimited(t, err)

	err = f.svc.ArchiveLabels(aliceCtx, []ModuleLabelRefInput{{Owner: "alice", Module: "weather", Label: "main"}})
	assertRateLimited(t, err)

	err = f.svc.UnarchiveLabels(aliceCtx, []ModuleLabelRefInput{{Owner: "alice", Module: "weather", Label: "main"}})
	assertRateLimited(t, err)

	_, err = f.svc.CreateOrganizations(aliceCtx, []CreateOrganizationInput{{Name: "acme2"}})
	assertRateLimited(t, err)

	_, err = f.svc.UpdateOrganizations(aliceCtx, []UpdateOrganizationInput{{Ref: OwnerRefInput{Name: "acme"}, Description: &desc}})
	assertRateLimited(t, err)

	err = f.svc.DeleteOrganizations(aliceCtx, []OwnerRefInput{{Name: "acme"}})
	assertRateLimited(t, err)

	_, err = f.svc.PutOrgMember(aliceCtx, OwnerRefInput{Name: "acme"}, "bob", storage.OrgRoleMember)
	assertRateLimited(t, err)

	err = f.svc.RemoveOrgMember(aliceCtx, OwnerRefInput{Name: "acme"}, "alice")
	assertRateLimited(t, err)

	// Org reads stay unthrottled.
	if _, err := f.svc.GetOrganizations(aliceCtx, []OwnerRefInput{{Name: "acme"}}); err != nil {
		t.Fatalf("GetOrganizations while throttled: %v", err)
	}
	if _, _, err := f.svc.ListOrganizations(aliceCtx, ListOrganizationsInput{}); err != nil {
		t.Fatalf("ListOrganizations while throttled: %v", err)
	}
	if _, err := f.svc.ListOrgMembers(aliceCtx, OwnerRefInput{Name: "acme"}); err != nil {
		t.Fatalf("ListOrgMembers while throttled: %v", err)
	}
}
