package registry

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/storage"
)

type auditRecord struct {
	Audit             bool   `json:"audit"`
	Actor             string `json:"actor"`
	Action            string `json:"action"`
	Target            string `json:"target"`
	Outcome           string `json:"outcome"`
	Visibility        string `json:"visibility"`
	VisibilityChanged bool   `json:"visibility_changed"`
	VisibilityFrom    string `json:"visibility_from"`
	VisibilityTo      string `json:"visibility_to"`
	Role              string `json:"role"`
}

func parseAuditRecords(t *testing.T, raw string) []auditRecord {
	t.Helper()
	var out []auditRecord
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var rec auditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		if rec.Audit {
			out = append(out, rec)
		}
	}
	return out
}

func assertAuditEvent(t *testing.T, recs []auditRecord, want auditRecord) auditRecord {
	t.Helper()
	for _, r := range recs {
		if r.Actor == want.Actor && r.Action == want.Action && r.Target == want.Target && r.Outcome == want.Outcome {
			return r
		}
	}
	t.Fatalf("missing audit record matching actor=%q action=%q target=%q outcome=%q in:\n%+v",
		want.Actor, want.Action, want.Target, want.Outcome, recs)
	return auditRecord{}
}

func TestStructuredAuditLogging(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Logger:             logger,
	})

	// 1. Org create (denied anonymous + success alice), update, member add/remove, delete.
	if _, err := f.svc.CreateOrganizations(anonCtx(), []CreateOrganizationInput{{Name: "deniedorg"}}); err == nil {
		t.Fatal("expected error for anonymous org create")
	}
	if _, err := f.svc.CreateOrganizations(ctxFor(f.alice), []CreateOrganizationInput{{Name: "acme", Description: "initial"}}); err != nil {
		t.Fatalf("CreateOrganizations: %v", err)
	}
	newDesc := "updated description"
	if _, err := f.svc.UpdateOrganizations(ctxFor(f.alice), []UpdateOrganizationInput{{
		Ref:         OwnerRefInput{Name: "acme"},
		Description: &newDesc,
	}}); err != nil {
		t.Fatalf("UpdateOrganizations: %v", err)
	}
	if _, err := f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "bob", storage.OrgRoleMember); err != nil {
		t.Fatalf("PutOrgMember: %v", err)
	}
	if err := f.svc.RemoveOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "bob"); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}

	// 2. Module create, upload commit + label, label archive/unarchive, module update (visibility change), module delete.
	mods, err := f.svc.CreateModules(ctxFor(f.alice), []CreateModuleInput{{
		Owner:      OwnerRefInput{Name: "acme"},
		Name:       "weather",
		Visibility: storage.VisibilityPrivate,
	}})
	if err != nil {
		t.Fatalf("CreateModules: %v", err)
	}
	mod := mods[0]

	// Denied update by non-member bob.
	pub := storage.VisibilityPublic
	if _, err := f.svc.UpdateModules(ctxFor(f.bob), []UpdateModuleInput{{
		Module:     ModuleRefInput{Owner: "acme", Module: "weather"},
		Visibility: &pub,
	}}); err == nil {
		t.Fatal("expected permission denied for bob updating acme/weather")
	}

	// Visibility change private -> public by alice.
	if _, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{
		Module:     ModuleRefInput{ID: mod.ID},
		Visibility: &pub,
	}}); err != nil {
		t.Fatalf("UpdateModules visibility: %v", err)
	}

	// Upload a commit so we have a label to archive/unarchive.
	if _, err := f.svc.Upload(ctxFor(f.alice), UploadInput{Contents: []UploadContent{{
		Module: ModuleRefInput{ID: mod.ID},
		Files:  []digest.File{{Path: "weather.proto", Content: []byte("syntax = \"proto3\";\n")}},
		Labels: []LabelRefInput{{Name: "v1"}},
	}}}); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if err := f.svc.ArchiveLabels(ctxFor(f.alice), []ModuleLabelRefInput{{
		Owner: "acme", Module: "weather", Label: "v1",
	}}); err != nil {
		t.Fatalf("ArchiveLabels: %v", err)
	}
	if err := f.svc.UnarchiveLabels(ctxFor(f.alice), []ModuleLabelRefInput{{
		Owner: "acme", Module: "weather", Label: "v1",
	}}); err != nil {
		t.Fatalf("UnarchiveLabels: %v", err)
	}

	// Delete module, then delete org.
	if err := f.svc.DeleteModules(ctxFor(f.alice), []ModuleRefInput{{ID: mod.ID}}); err != nil {
		t.Fatalf("DeleteModules: %v", err)
	}
	if err := f.svc.DeleteOrganizations(ctxFor(f.alice), []OwnerRefInput{{Name: "acme"}}); err != nil {
		t.Fatalf("DeleteOrganizations: %v", err)
	}

	recs := parseAuditRecords(t, logBuf.String())

	assertAuditEvent(t, recs, auditRecord{Actor: "anonymous", Action: "org.create", Target: "org:deniedorg", Outcome: "denied"})
	assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "org.create", Target: "org:acme", Outcome: "success"})
	assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "org.update", Target: "org:acme", Outcome: "success"})
	memRec := assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "org.member.add", Target: "org:acme/member:bob", Outcome: "success"})
	if memRec.Role != "member" {
		t.Errorf("org.member.add role = %q, want member", memRec.Role)
	}
	assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "org.member.remove", Target: "org:acme/member:bob", Outcome: "success"})

	modCreate := assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "module.create", Target: "module:acme/weather", Outcome: "success"})
	if modCreate.Visibility != "private" {
		t.Errorf("module.create visibility = %q, want private", modCreate.Visibility)
	}
	assertAuditEvent(t, recs, auditRecord{Actor: "bob", Action: "module.update", Target: "module:acme/weather", Outcome: "denied"})

	modUpdate := assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "module.update", Target: "module:acme/weather", Outcome: "success"})
	if !modUpdate.VisibilityChanged || modUpdate.VisibilityFrom != "private" || modUpdate.VisibilityTo != "public" {
		t.Errorf("module.update visibility fields = (changed=%v from=%q to=%q), want (true, private, public)",
			modUpdate.VisibilityChanged, modUpdate.VisibilityFrom, modUpdate.VisibilityTo)
	}

	assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "label.archive", Target: "label:acme/weather:v1", Outcome: "success"})
	assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "label.unarchive", Target: "label:acme/weather:v1", Outcome: "success"})
	assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "module.delete", Target: "module:acme/weather", Outcome: "success"})
	assertAuditEvent(t, recs, auditRecord{Actor: "alice", Action: "org.delete", Target: "org:acme", Outcome: "success"})
}
