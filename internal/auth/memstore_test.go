package auth_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

// memStore is a thread-safe in-memory fake implementing the owner/user/token
// subset of storage.MetadataStore for unit tests.
type memStore struct {
	storage.MetadataStore

	mu           sync.Mutex
	users        map[string]storage.User
	usersByName  map[string]string
	tokens       map[string]storage.Token
	tokensByHash map[string]string

	// Optional error injection hooks for failure-path tests.
	getTokenErr error
	getUserErr  error
	touchErr    error
	touchCalls  int
}

func newMemStore() *memStore {
	return &memStore{
		users:        make(map[string]storage.User),
		usersByName:  make(map[string]string),
		tokens:       make(map[string]storage.Token),
		tokensByHash: make(map[string]string),
	}
}

func (m *memStore) CreateUser(_ context.Context, u storage.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := strings.ToLower(u.Username)
	if _, exists := m.usersByName[key]; exists {
		return storage.ErrAlreadyExists
	}
	if _, exists := m.users[u.ID]; exists {
		return storage.ErrAlreadyExists
	}
	m.users[u.ID] = u
	m.usersByName[key] = u.ID
	return nil
}

func (m *memStore) GetUserByID(_ context.Context, id string) (storage.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.getUserErr != nil {
		return storage.User{}, m.getUserErr
	}
	u, ok := m.users[id]
	if !ok {
		return storage.User{}, storage.ErrNotFound
	}
	return u, nil
}

func (m *memStore) GetUserByUsername(_ context.Context, username string) (storage.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.getUserErr != nil {
		return storage.User{}, m.getUserErr
	}
	id, ok := m.usersByName[strings.ToLower(username)]
	if !ok {
		return storage.User{}, storage.ErrNotFound
	}
	return m.users[id], nil
}

func (m *memStore) UpdateUser(_ context.Context, u storage.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.users[u.ID]
	if !ok {
		return storage.ErrNotFound
	}
	existing.Admin = u.Admin
	existing.Deactivated = u.Deactivated
	existing.UpdateTime = u.UpdateTime
	m.users[u.ID] = existing
	return nil
}

func (m *memStore) CreateToken(_ context.Context, t storage.Token) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(t.Hash) != 32 {
		return errors.New("memstore: token hash must be 32 bytes")
	}
	if _, ok := m.users[t.UserID]; !ok {
		return storage.ErrNotFound
	}
	hashKey := string(t.Hash)
	if _, exists := m.tokensByHash[hashKey]; exists {
		return storage.ErrAlreadyExists
	}
	m.tokens[t.ID] = cloneToken(t)
	m.tokensByHash[hashKey] = t.ID
	return nil
}

func (m *memStore) GetTokenByHash(_ context.Context, hash []byte) (storage.Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.getTokenErr != nil {
		return storage.Token{}, m.getTokenErr
	}
	id, ok := m.tokensByHash[string(hash)]
	if !ok {
		return storage.Token{}, storage.ErrNotFound
	}
	return cloneToken(m.tokens[id]), nil
}

func (m *memStore) TouchToken(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.touchCalls++
	if m.touchErr != nil {
		return m.touchErr
	}
	tok, ok := m.tokens[id]
	if !ok {
		return storage.ErrNotFound
	}
	ts := at.UTC()
	tok.LastUsedTime = &ts
	m.tokens[id] = tok
	return nil
}

func (m *memStore) ListTokensForUser(_ context.Context, userID string) ([]storage.Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []storage.Token
	for _, tok := range m.tokens {
		if tok.UserID == userID {
			out = append(out, cloneToken(tok))
		}
	}
	return out, nil
}

func (m *memStore) DeleteToken(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	tok, ok := m.tokens[id]
	if !ok {
		return storage.ErrNotFound
	}
	delete(m.tokensByHash, string(tok.Hash))
	delete(m.tokens, id)
	return nil
}

func (m *memStore) WithTx(_ context.Context, fn func(tx storage.MetadataStore) error) error {
	return fn(m)
}

func (m *memStore) Ping(_ context.Context) error { return nil }
func (m *memStore) Close() error                 { return nil }

func cloneToken(t storage.Token) storage.Token {
	cp := t
	if t.Hash != nil {
		cp.Hash = append([]byte(nil), t.Hash...)
	}
	if t.ExpireTime != nil {
		exp := *t.ExpireTime
		cp.ExpireTime = &exp
	}
	if t.LastUsedTime != nil {
		lu := *t.LastUsedTime
		cp.LastUsedTime = &lu
	}
	return cp
}
