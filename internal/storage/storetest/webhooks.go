package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

func testWebhooks(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	org := mustCreateOrg(t, s, "acme", baseTime)
	other := mustCreateOrg(t, s, "other", baseTime)
	modA := mustCreateModule(t, s, org.ID, "alpha")
	modB := mustCreateModule(t, s, org.ID, "beta")

	// Owner-wide active webhook for both events.
	wOrg := storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   org.ID,
		URL:       "https://hooks.example.com/org",
		Secret:    "s3cr3t",
		Events:    "commit.pushed,label.updated",
		Active:    true,
		CreatedAt: baseTime,
		UpdatedAt: baseTime,
	}
	if err := s.CreateWebhook(ctx, wOrg); err != nil {
		t.Fatalf("CreateWebhook(org): %v", err)
	}
	// Duplicate ID fails with ErrAlreadyExists.
	if err := s.CreateWebhook(ctx, wOrg); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateWebhook = %v, want ErrAlreadyExists", err)
	}
	// Unknown owner fails with ErrNotFound.
	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   storage.NewID(),
		URL:       "https://hooks.example.com/nope",
		Events:    "commit.pushed",
		Active:    true,
		CreatedAt: baseTime,
		UpdatedAt: baseTime,
	}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("CreateWebhook(unknown owner) = %v, want ErrNotFound", err)
	}
	// Unknown module fails with ErrNotFound.
	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   org.ID,
		ModuleID:  storage.NewID(),
		URL:       "https://hooks.example.com/nope-mod",
		Events:    "commit.pushed",
		Active:    true,
		CreatedAt: baseTime,
		UpdatedAt: baseTime,
	}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("CreateWebhook(unknown module) = %v, want ErrNotFound", err)
	}

	// Module-scoped active webhook (commit.pushed only).
	wModA := storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   org.ID,
		ModuleID:  modA.ID,
		URL:       "https://hooks.example.com/alpha",
		Secret:    "",
		Events:    "commit.pushed",
		Active:    true,
		CreatedAt: baseTime.Add(time.Second),
		UpdatedAt: baseTime.Add(time.Second),
	}
	if err := s.CreateWebhook(ctx, wModA); err != nil {
		t.Fatalf("CreateWebhook(modA): %v", err)
	}

	// Inactive module-scoped webhook should appear in ListWebhooks but not ListMatchingWebhooks.
	wInactive := storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   org.ID,
		ModuleID:  modA.ID,
		URL:       "https://hooks.example.com/inactive",
		Events:    "commit.pushed,label.updated",
		Active:    false,
		CreatedAt: baseTime.Add(2 * time.Second),
		UpdatedAt: baseTime.Add(2 * time.Second),
	}
	if err := s.CreateWebhook(ctx, wInactive); err != nil {
		t.Fatalf("CreateWebhook(inactive): %v", err)
	}

	// Module B webhook (label.updated only).
	wModB := storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   org.ID,
		ModuleID:  modB.ID,
		URL:       "https://hooks.example.com/beta",
		Events:    "label.updated",
		Active:    true,
		CreatedAt: baseTime.Add(3 * time.Second),
		UpdatedAt: baseTime.Add(3 * time.Second),
	}
	if err := s.CreateWebhook(ctx, wModB); err != nil {
		t.Fatalf("CreateWebhook(modB): %v", err)
	}

	// Other owner webhook must be isolated.
	wOther := storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   other.ID,
		URL:       "https://hooks.example.com/other",
		Events:    "commit.pushed,label.updated",
		Active:    true,
		CreatedAt: baseTime.Add(4 * time.Second),
		UpdatedAt: baseTime.Add(4 * time.Second),
	}
	if err := s.CreateWebhook(ctx, wOther); err != nil {
		t.Fatalf("CreateWebhook(other): %v", err)
	}

	// GetWebhook round-trip.
	got, err := s.GetWebhook(ctx, wOrg.ID)
	if err != nil {
		t.Fatalf("GetWebhook(org): %v", err)
	}
	if !reflect.DeepEqual(got, wOrg) {
		t.Fatalf("GetWebhook = %+v, want %+v", got, wOrg)
	}
	if _, err := s.GetWebhook(ctx, storage.NewID()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetWebhook(missing) = %v, want ErrNotFound", err)
	}

	// ListWebhooks by owner only returns all webhooks of that owner in created_at order.
	allOrg, err := s.ListWebhooks(ctx, org.ID, "")
	if err != nil {
		t.Fatalf("ListWebhooks(org): %v", err)
	}
	if !reflect.DeepEqual(allOrg, []storage.Webhook{wOrg, wModA, wInactive, wModB}) {
		t.Fatalf("ListWebhooks(org) = %+v", allOrg)
	}

	// ListWebhooks scoped to modA returns only modA's webhooks.
	onlyModA, err := s.ListWebhooks(ctx, org.ID, modA.ID)
	if err != nil {
		t.Fatalf("ListWebhooks(org, modA): %v", err)
	}
	if !reflect.DeepEqual(onlyModA, []storage.Webhook{wModA, wInactive}) {
		t.Fatalf("ListWebhooks(org, modA) = %+v", onlyModA)
	}

	// ListMatchingWebhooks for org/modA commit.pushed => wOrg + wModA (excludes inactive and modB).
	matched, err := s.ListMatchingWebhooks(ctx, org.ID, modA.ID, storage.WebhookEventCommitPushed)
	if err != nil {
		t.Fatalf("ListMatchingWebhooks(modA, commit.pushed): %v", err)
	}
	if !reflect.DeepEqual(matched, []storage.Webhook{wOrg, wModA}) {
		t.Fatalf("ListMatchingWebhooks(modA, commit.pushed) = %+v, want [wOrg, wModA]", matched)
	}

	// ListMatchingWebhooks for org/modA label.updated => wOrg only.
	matched, err = s.ListMatchingWebhooks(ctx, org.ID, modA.ID, storage.WebhookEventLabelUpdated)
	if err != nil {
		t.Fatalf("ListMatchingWebhooks(modA, label.updated): %v", err)
	}
	if !reflect.DeepEqual(matched, []storage.Webhook{wOrg}) {
		t.Fatalf("ListMatchingWebhooks(modA, label.updated) = %+v, want [wOrg]", matched)
	}

	// ListMatchingWebhooks for org/modB label.updated => wOrg + wModB.
	matched, err = s.ListMatchingWebhooks(ctx, org.ID, modB.ID, storage.WebhookEventLabelUpdated)
	if err != nil {
		t.Fatalf("ListMatchingWebhooks(modB, label.updated): %v", err)
	}
	if !reflect.DeepEqual(matched, []storage.Webhook{wOrg, wModB}) {
		t.Fatalf("ListMatchingWebhooks(modB, label.updated) = %+v, want [wOrg, wModB]", matched)
	}

	// Non-matching event (including prefix of a real event) returns empty.
	matched, err = s.ListMatchingWebhooks(ctx, org.ID, modA.ID, "commit")
	if err != nil || len(matched) != 0 {
		t.Fatalf("ListMatchingWebhooks(prefix) = %+v, %v; want empty", matched, err)
	}

	// DeleteWebhook deletes existing and returns ErrNotFound for missing.
	if err := s.DeleteWebhook(ctx, wModA.ID); err != nil {
		t.Fatalf("DeleteWebhook: %v", err)
	}
	if err := s.DeleteWebhook(ctx, wModA.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteWebhook(again) = %v, want ErrNotFound", err)
	}

	// Deleting a module cascades its module-scoped webhooks.
	if err := s.DeleteModule(ctx, modB.ID); err != nil {
		t.Fatalf("DeleteModule(modB): %v", err)
	}
	if _, err := s.GetWebhook(ctx, wModB.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetWebhook(modB after module delete) = %v, want ErrNotFound", err)
	}

	// Deleting an owner cascades its webhooks.
	if err := s.DeleteOwner(ctx, other.ID); err != nil {
		t.Fatalf("DeleteOwner(other): %v", err)
	}
	if _, err := s.GetWebhook(ctx, wOther.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetWebhook(other after owner delete) = %v, want ErrNotFound", err)
	}
}
