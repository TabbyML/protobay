// Package storetest is the storage.MetadataStore contract suite. Every
// MetadataStore implementation runs it from its own tests:
//
//	func TestContract(t *testing.T) { storetest.Run(t, newStore) }
//
// The suite only uses the MetadataStore interface, so it checks observable
// behavior (sentinels, ordering, pagination, cascades, transactions) rather
// than schema details.
package storetest

import (
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

// NewStoreFunc returns an empty, migrated store for one test. It must register
// any cleanup (including Close) with t.Cleanup.
type NewStoreFunc func(t *testing.T) storage.MetadataStore

// Run executes every contract test as a subtest, each against a fresh store.
func Run(t *testing.T, newStore NewStoreFunc) {
	for _, tc := range []struct {
		name string
		fn   func(t *testing.T, s storage.MetadataStore)
	}{
		// Owners and users.
		{"OwnerCRUD", testOwnerCRUD},
		{"UserCRUD", testUserCRUD},
		{"ListUsers", testListUsers},
		{"ListInactiveUsers", testListInactiveUsers},
		{"DeleteUser", testDeleteUser},
		{"UpdateOwner", testUpdateOwner},
		{"DeleteOwner", testDeleteOwner},
		{"ListOwners", testListOwners},
		{"UserPasswordHash", testUserPasswordHash},
		// Tokens.
		{"TokenCRUD", testTokenCRUD},
		{"GetTokenByID", testGetTokenByID},
		{"TokenScopes", testTokenScopes},
		// Modules.
		{"ModuleCRUD", testModuleCRUD},
		{"ListModules", testListModules},
		{"SearchModules", testSearchModules},
		{"DeleteModuleCascades", testDeleteModuleCascades},
		{"DeleteModuleWithInternalDeps", testDeleteModuleWithInternalDeps},
		{"OwnerQuotas", testOwnerQuotas},
		// Commits.
		{"CommitRoundTrip", testCommitRoundTrip},
		{"CommitWithoutCreator", testCommitWithoutCreator},
		{"CreateCommitIsAtomic", testCreateCommitIsAtomic},
		{"ListCommitsPagination", testListCommitsPagination},
		{"ScanBlobReferences", testScanBlobReferences},
		{"ExternalCommits", testExternalCommits},
		// Labels.
		{"UpsertLabelHistory", testUpsertLabelHistory},
		{"LabelGetArchiveAndList", testLabelGetArchiveAndList},
		{"ListLabelsOrder", testListLabelsOrder},
		{"ListLabelHistoryPagination", testListLabelHistoryPagination},
		{"ConcurrentLabelUpserts", testConcurrentLabelUpserts},
		// Organizations.
		{"OrgMembers", testOrgMembers},
		// Device authorizations.
		{"DeviceAuthorizations", testDeviceAuthorizations},
		// External identities.
		{"ExternalIdentities", testExternalIdentities},
		// Webhooks.
		{"Webhooks", testWebhooks},
		// Web sessions.
		{"WebSessions", testWebSessions},
		// Transactions and lifecycle.
		{"WithTxCommitAndNestedReuse", testWithTxCommitAndNestedReuse},
		{"WithTxRollback", testWithTxRollback},
		{"WithTxNestedErrorRollsBackOuter", testWithTxNestedErrorRollsBackOuter},
		{"WithTxPanicRollsBack", testWithTxPanicRollsBack},
		{"CloseInsideTxFails", testCloseInsideTxFails},
		{"Ping", testPing},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, newStore(t)) })
	}
}

// baseTime is a fixed, microsecond-aligned timestamp: stores persist unix micros.
var baseTime = time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)

// digest returns a 64-byte SHAKE256 digest (commit/file digest size).
func digest(s string) []byte { return sha3.SumSHAKE256([]byte(s), 64) }

// hash32 returns a 32-byte SHA-256 digest (token/device-code hash size).
func hash32(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func mustCreateUser(t *testing.T, s storage.MetadataStore, username string) storage.User {
	t.Helper()
	u := storage.User{ID: storage.NewID(), Username: username, CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	return u
}

func mustCreateOrg(t *testing.T, s storage.MetadataStore, name string, at time.Time) storage.Owner {
	t.Helper()
	o := storage.Owner{ID: storage.NewID(), Name: name, Kind: storage.OwnerKindOrganization,
		CreateTime: at, UpdateTime: at}
	if err := s.CreateOwner(context.Background(), o); err != nil {
		t.Fatalf("CreateOwner(%s): %v", name, err)
	}
	return o
}

func mustCreateModule(t *testing.T, s storage.MetadataStore, ownerID, name string) storage.Module {
	t.Helper()
	m := storage.Module{
		ID: storage.NewID(), OwnerID: ownerID, Name: name, Visibility: storage.VisibilityPublic,
		State: storage.ModuleStateActive, DefaultLabelName: "main", CreateTime: baseTime, UpdateTime: baseTime,
	}
	if err := s.CreateModule(context.Background(), m); err != nil {
		t.Fatalf("CreateModule(%s): %v", name, err)
	}
	return m
}

func newCommit(m storage.Module, userID, seed string, at time.Time) storage.Commit {
	return storage.Commit{
		ID:              storage.NewID(),
		OwnerID:         m.OwnerID,
		ModuleID:        m.ID,
		B5Digest:        digest("b5" + seed),
		B4Digest:        digest("b4" + seed),
		V1BufYAMLDigest: digest("yaml" + seed),
		CreatedByUserID: userID,
		CreateTime:      at,
	}
}

func mustCreateCommit(t *testing.T, s storage.MetadataStore, c storage.Commit) storage.Commit {
	t.Helper()
	if err := s.CreateCommit(context.Background(), c); err != nil {
		t.Fatalf("CreateCommit: %v", err)
	}
	return c
}

func ownerIDs(os []storage.Owner) []string {
	var out []string
	for _, o := range os {
		out = append(out, o.ID)
	}
	return out
}

func labelNames(ls []storage.Label) string {
	out := ""
	for _, l := range ls {
		out += l.Name + ","
	}
	return out
}
