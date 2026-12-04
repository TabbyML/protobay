// Package upstream fetches, cryptographically verifies (B5), and caches commits
// from configured upstream BSR-compatible registries.
package upstream

import "errors"

var (
	// ErrUpstreamsDisabled is returned when registry.upstreams.enabled is false.
	ErrUpstreamsDisabled = errors.New("upstream: cross-registry upstreams are disabled")
	// ErrRegistryNotAllowed is returned when a requested upstream host is not in the allowlist.
	ErrRegistryNotAllowed = errors.New("upstream: registry is not in allowlist")
	// ErrOfflineCacheMiss is returned when offline mode is enabled and a commit is not cached.
	ErrOfflineCacheMiss = errors.New("upstream: commit not cached and offline mode is enabled")
	// ErrDigestMismatch is returned when a commit's recomputed B5 digest does not match upstream metadata.
	ErrDigestMismatch = errors.New("upstream: b5 digest mismatch")
	// ErrMaxCommitBytes is returned when downloaded commit files exceed max_commit_bytes.
	ErrMaxCommitBytes = errors.New("upstream: commit exceeds max_commit_bytes")
	// ErrMaxDepDepth is returned when transitive dependency resolution exceeds max_dep_depth.
	ErrMaxDepDepth = errors.New("upstream: dependency graph exceeds max_dep_depth")
	// ErrDepCycle is returned when a dependency cycle is detected.
	ErrDepCycle = errors.New("upstream: dependency cycle detected")
	// ErrSSRFBlocked is returned when an outbound connection resolves to a private or restricted IP.
	ErrSSRFBlocked = errors.New("upstream: connection to restricted IP blocked")
	// ErrInvalidCommit is returned when a commit reference or upstream response is malformed.
	ErrInvalidCommit = errors.New("upstream: invalid commit")
)
