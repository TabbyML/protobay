package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/storage"
)

func assertQuotaExceeded(t *testing.T, err error, wantResource string) *QuotaExceededError {
	t.Helper()
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("error = %v, want errors.Is(ErrQuotaExceeded)", err)
	}
	var qe *QuotaExceededError
	if !errors.As(err, &qe) {
		t.Fatalf("error = %T, want *QuotaExceededError", err)
	}
	if qe.Resource != wantResource {
		t.Fatalf("QuotaExceededError.Resource = %q, want %q (err=%v)", qe.Resource, wantResource, err)
	}
	return qe
}

func TestModuleCountQuota(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Quotas:             Quotas{MaxModulesPerUser: 2},
	})
	ctx := context.Background()
	aliceCtx := ctxFor(f.alice)
	bobCtx := ctxFor(f.bob)

	// Alice creates 1 module (1/2).
	m1 := f.createModule(t, f.alice, "alice", "mod1", storage.VisibilityPublic)

	// A batch of 2 would make 3 > 2: rejected atomically with 0 modules added.
	_, err := f.svc.CreateModules(aliceCtx, []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "mod2"},
		{Owner: OwnerRefInput{Name: "alice"}, Name: "mod3"},
	})
	qe := assertQuotaExceeded(t, err, "modules")
	if qe.Current != 1 || qe.Delta != 2 || qe.Limit != 2 {
		t.Fatalf("QuotaExceededError = %+v, want Current=1 Delta=2 Limit=2", qe)
	}
	if !strings.Contains(qe.Error(), "1") || !strings.Contains(qe.Error(), "2") {
		t.Fatalf("error message %q should name usage and limit", qe.Error())
	}
	if n, err := f.meta.CountModulesByOwner(ctx, f.alice.ID); err != nil || n != 1 {
		t.Fatalf("alice module count after failed batch = %d, %v; want 1", n, err)
	}

	// Single create fills the quota (2/2).
	f.createModule(t, f.alice, "alice", "mod2", storage.VisibilityPublic)

	// Next create by Alice fails.
	_, err = f.svc.CreateModules(aliceCtx, []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "mod3"},
	})
	qe = assertQuotaExceeded(t, err, "modules")
	if qe.Current != 2 || qe.Delta != 1 || qe.Limit != 2 {
		t.Fatalf("QuotaExceededError = %+v, want Current=2 Delta=1 Limit=2", qe)
	}

	// Admin creating under Alice's user account is also bound by Alice's quota.
	_, err = f.svc.CreateModules(ctxFor(f.admin), []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "byadmin"},
	})
	assertQuotaExceeded(t, err, "modules")

	// Bob has an independent quota.
	if _, err := f.svc.CreateModules(bobCtx, []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "bob"}, Name: "bob1"},
		{Owner: OwnerRefInput{Name: "bob"}, Name: "bob2"},
	}); err != nil {
		t.Fatalf("Bob CreateModules: %v", err)
	}

	// Deleting one of Alice's modules frees a slot.
	if err := f.svc.DeleteModules(aliceCtx, []ModuleRefInput{{ID: m1.ID}}); err != nil {
		t.Fatalf("DeleteModules: %v", err)
	}
	if _, err := f.svc.CreateModules(aliceCtx, []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "mod3"},
	}); err != nil {
		t.Fatalf("CreateModules after delete: %v", err)
	}
}

func TestStoredBytesQuota(t *testing.T) {
	p1 := "syntax = \"proto3\";\npackage a.v1;\nmessage A {}\n" // 46 bytes
	p2 := "syntax = \"proto3\";\npackage b.v1;\nmessage B {}\n" // 46 bytes
	p3 := "syntax = \"proto3\";\npackage c.v1;\nmessage C {}\n" // 46 bytes
	limit := int64(len(p1) + len(p2))                           // fits p1 + p2 exactly (92 bytes)

	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Quotas:             Quotas{MaxStoredBytesPerUser: limit},
	})
	ctx := context.Background()
	aliceCtx := ctxFor(f.alice)
	bobCtx := ctxFor(f.bob)

	m1 := f.createModule(t, f.alice, "alice", "mod1", storage.VisibilityPublic)
	m2 := f.createModule(t, f.alice, "alice", "mod2", storage.VisibilityPublic)
	f.createModule(t, f.bob, "bob", "bobmod", storage.VisibilityPublic)

	// Upload 1: p1 (46 bytes) -> 46/92.
	f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "mod1", file("a/v1/a.proto", p1))},
	})
	if used, err := f.meta.SumStoredBytesByOwner(ctx, f.alice.ID); err != nil || used != int64(len(p1)) {
		t.Fatalf("stored bytes after upload 1 = %d, %v; want %d", used, err, len(p1))
	}

	// Upload 2: reuses p1 (already stored) + adds p2 (46 new bytes) -> 92/92 (allowed).
	f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "mod1", file("a/v1/a.proto", p1), file("b/v1/b.proto", p2))},
	})
	if used, err := f.meta.SumStoredBytesByOwner(ctx, f.alice.ID); err != nil || used != limit {
		t.Fatalf("stored bytes after upload 2 = %d, %v; want %d", used, err, limit)
	}

	// Upload 3: idempotent re-upload of identical commit to a new label adds 0 bytes -> allowed.
	if _, err := f.svc.Upload(aliceCtx, UploadInput{
		Contents: []UploadContent{{
			Module: ModuleRefInput{Owner: "alice", Module: "mod1"},
			Files:  []digest.File{file("a/v1/a.proto", p1), file("b/v1/b.proto", p2)},
			Labels: []LabelRefInput{{Name: "v1"}},
		}},
	}); err != nil {
		t.Fatalf("idempotent re-upload at quota limit failed: %v", err)
	}

	// Upload 4: adding p3 (46 new bytes) would reach 138 > 92 -> rejected and rolled back.
	_, err := f.svc.Upload(aliceCtx, UploadInput{
		Contents: []UploadContent{{
			Module: ModuleRefInput{Owner: "alice", Module: "mod2"},
			Files:  []digest.File{file("c/v1/c.proto", p3)},
			Labels: []LabelRefInput{{Name: "v2"}},
		}},
	})
	qe := assertQuotaExceeded(t, err, "stored_bytes")
	if qe.Current != limit || qe.Delta != int64(len(p3)) || qe.Limit != limit {
		t.Fatalf("QuotaExceededError = %+v, want Current=%d Delta=%d Limit=%d", qe, limit, len(p3), limit)
	}
	// Verify transaction rolled back: mod2 has no commits and no labels.
	commits, _, err := f.meta.ListCommits(ctx, storage.ListCommitsQuery{ModuleID: m2.ID})
	if err != nil || len(commits) != 0 {
		t.Fatalf("mod2 commits after rejected upload = %d, %v; want 0", len(commits), err)
	}
	if _, err := f.meta.GetLabelByName(ctx, m2.ID, "v2"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("mod2 label v2 after rejected upload = %v, want ErrNotFound", err)
	}

	// Bob is unaffected by Alice's storage quota.
	if _, err := f.svc.Upload(bobCtx, UploadInput{
		Contents: []UploadContent{content("bob", "bobmod", file("c/v1/c.proto", p3))},
	}); err != nil {
		t.Fatalf("Bob Upload: %v", err)
	}

	// Deleting mod1 frees Alice's stored bytes so uploading p3 to mod2 now succeeds.
	if err := f.svc.DeleteModules(aliceCtx, []ModuleRefInput{{ID: m1.ID}}); err != nil {
		t.Fatalf("DeleteModules(m1): %v", err)
	}
	if _, err := f.svc.Upload(aliceCtx, UploadInput{
		Contents: []UploadContent{content("alice", "mod2", file("c/v1/c.proto", p3))},
	}); err != nil {
		t.Fatalf("Alice Upload after deleting m1: %v", err)
	}
}

func TestStoredBytesQuotaMultiModuleBatchAtomic(t *testing.T) {
	p1 := "syntax = \"proto3\";\npackage a.v1;\nmessage A {}\n" // 46 bytes
	p2 := "syntax = \"proto3\";\npackage b.v1;\nmessage B {}\n" // 46 bytes

	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Quotas:             Quotas{MaxStoredBytesPerUser: int64(len(p1)) + 10}, // fits one, not both
	})
	m1 := f.createModule(t, f.alice, "alice", "mod1", storage.VisibilityPublic)
	m2 := f.createModule(t, f.alice, "alice", "mod2", storage.VisibilityPublic)

	_, err := f.svc.Upload(ctxFor(f.alice), UploadInput{
		Contents: []UploadContent{
			content("alice", "mod1", file("a/v1/a.proto", p1)),
			content("alice", "mod2", file("b/v1/b.proto", p2)),
		},
	})
	assertQuotaExceeded(t, err, "stored_bytes")

	// Neither module committed.
	for _, m := range []storage.Module{m1, m2} {
		cs, _, err := f.meta.ListCommits(context.Background(), storage.ListCommitsQuery{ModuleID: m.ID})
		if err != nil || len(cs) != 0 {
			t.Fatalf("module %s commits = %d, %v; want 0", m.Name, len(cs), err)
		}
	}
}

func TestQuotasUnlimitedWhenZero(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Quotas:             Quotas{MaxModulesPerUser: 0, MaxStoredBytesPerUser: 0},
	})
	for i := range 5 {
		name := fmt.Sprintf("mod%d", i)
		f.createModule(t, f.alice, "alice", name, storage.VisibilityPublic)
		body := fmt.Sprintf("syntax = \"proto3\";\npackage m%d.v1;\n// %s\n", i, strings.Repeat("x", 2048))
		f.upload(t, f.alice, UploadInput{
			Contents: []UploadContent{content("alice", name, file(fmt.Sprintf("m%d/v1/m.proto", i), body))},
		})
	}
}

func TestQuotasDoNotApplyToOrganizations(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Quotas: Quotas{
			MaxModulesPerUser:     1,
			MaxStoredBytesPerUser: 20,
		},
	})
	aliceCtx := ctxFor(f.alice)

	// Alice creates an organization "acme" (she becomes org owner).
	if _, err := f.svc.CreateOrganizations(aliceCtx, []CreateOrganizationInput{{Name: "acme"}}); err != nil {
		t.Fatalf("CreateOrganizations: %v", err)
	}

	// Org can create multiple modules and upload > 20 bytes freely.
	for i := range 3 {
		name := fmt.Sprintf("orgmod%d", i)
		f.createModule(t, f.alice, "acme", name, storage.VisibilityPublic)
		body := fmt.Sprintf("syntax = \"proto3\";\npackage acme.m%d.v1;\nmessage Big { string payload = 1; }\n", i)
		f.upload(t, f.alice, UploadInput{
			Contents: []UploadContent{content("acme", name, file(fmt.Sprintf("acme/m%d/v1/m.proto", i), body))},
		})
	}

	// Meanwhile Alice's personal user account is still restricted by the quotas.
	f.createModule(t, f.alice, "alice", "personal1", storage.VisibilityPublic)
	_, err := f.svc.CreateModules(aliceCtx, []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "personal2"},
	})
	assertQuotaExceeded(t, err, "modules")

	_, err = f.svc.Upload(aliceCtx, UploadInput{
		Contents: []UploadContent{content("alice", "personal1", file("p/v1/p.proto", "syntax = \"proto3\";\npackage p.v1;\nmessage P {}\n"))},
	})
	assertQuotaExceeded(t, err, "stored_bytes")
}

func TestQuotasConcurrentCreateModulesAtomic(t *testing.T) {
	const (
		limit   = 3
		workers = 12
	)
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Quotas:             Quotas{MaxModulesPerUser: limit},
	})
	aliceCtx := ctxFor(f.alice)

	start := make(chan struct{})
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = f.svc.CreateModules(aliceCtx, []CreateModuleInput{{
				Owner: OwnerRefInput{Name: "alice"},
				Name:  fmt.Sprintf("concurrent-%02d", i),
			}})
		}(i)
	}
	close(start)
	wg.Wait()

	var succeeded, quotaFailed int
	for i, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrQuotaExceeded):
			quotaFailed++
		default:
			t.Errorf("worker %d unexpected error: %v", i, err)
		}
	}
	if succeeded != limit || quotaFailed != workers-limit {
		t.Fatalf("succeeded=%d quotaFailed=%d; want %d and %d", succeeded, quotaFailed, limit, workers-limit)
	}
	if got, err := f.meta.CountModulesByOwner(context.Background(), f.alice.ID); err != nil || got != limit {
		t.Fatalf("final CountModulesByOwner = %d, %v; want %d", got, err, limit)
	}
}

func TestQuotasConcurrentUploadAtomic(t *testing.T) {
	const (
		maxCommits = 3
		workers    = 10
	)
	// Build distinct .proto payloads of identical byte length.
	payloads := make([]string, workers)
	for i := range workers {
		payloads[i] = fmt.Sprintf("syntax = \"proto3\";\npackage u%02d.v1;\nmessage Msg%02d {}\n", i, i)
	}
	payloadLen := int64(len(payloads[0]))
	for i, p := range payloads {
		if int64(len(p)) != payloadLen {
			t.Fatalf("payload %d len = %d, want %d", i, len(p), payloadLen)
		}
	}
	maxBytes := payloadLen * maxCommits

	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Quotas:             Quotas{MaxStoredBytesPerUser: maxBytes},
	})
	aliceCtx := ctxFor(f.alice)
	for i := range workers {
		f.createModule(t, f.alice, "alice", fmt.Sprintf("m%02d", i), storage.VisibilityPublic)
	}

	start := make(chan struct{})
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = f.svc.Upload(aliceCtx, UploadInput{
				Contents: []UploadContent{content(
					"alice",
					fmt.Sprintf("m%02d", i),
					file(fmt.Sprintf("u%02d/v1/u.proto", i), payloads[i]),
				)},
			})
		}(i)
	}
	close(start)
	wg.Wait()

	var succeeded, quotaFailed int
	for i, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrQuotaExceeded):
			quotaFailed++
		default:
			t.Errorf("worker %d unexpected error: %v", i, err)
		}
	}
	if succeeded != maxCommits || quotaFailed != workers-maxCommits {
		t.Fatalf("succeeded=%d quotaFailed=%d; want %d and %d", succeeded, quotaFailed, maxCommits, workers-maxCommits)
	}
	if got, err := f.meta.SumStoredBytesByOwner(context.Background(), f.alice.ID); err != nil || got != maxBytes {
		t.Fatalf("final SumStoredBytesByOwner = %d, %v; want %d", got, err, maxBytes)
	}
}
