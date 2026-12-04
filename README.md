# <img src="docs/assets/favicon.svg" alt="protobay" width="28" height="28"> protobay

A self-hosted [Buf Schema Registry](https://buf.build/docs/bsr) (BSR) server written in Go,
compatible with the official [`buf`](https://github.com/bufbuild/buf) CLI.

`protobay` provides the core BSR workflows — module
push/pull, dependency resolution, FileDescriptorSet generation, organizations, browser-based
`buf registry login`, and a built-in web UI with API docs — against your own infrastructure,
while remaining a drop-in target for `buf` clients.

- Website: <https://protobay.dev>
- Live demo: <https://demo.protobay.dev> (public playground)
- Repository: <https://github.com/TabbyML/protobay>
- License: Apache-2.0 (see [LICENSE](LICENSE))

## Features

- BSR-compatible ConnectRPC surface (Connect, gRPC, and gRPC-Web) for module upload,
  resolution, download, labels (with `update_time` ordering), graph traversal, and
  FileDescriptorSet generation.
- Works with the official `buf` CLI: `buf registry login` (OAuth2 device flow or
  `--token-stdin`), `buf push`, `buf dep update`, `buf export`, `buf build`, `buf breaking`,
  and `buf registry organization create`.
- B5 (SHAKE256) module digests computed byte-for-byte the same way as `buf`, so clients
  verify digests locally. Legacy v1beta1 B4 digests are synthesized on the server.
- Opt-in cross-registry dependencies (`registry.upstreams`): depend on modules from
  `buf.build` or sibling BSR-compatible registries with SSRF protection, local B5 digest
  verification, and offline commit/blob caching.
- Pluggable storage: SQLite (`modernc.org/sqlite`, no cgo) or PostgreSQL metadata store;
  content-addressed blobs on the local filesystem or any S3-compatible object store
  (AWS S3, Cloudflare R2, MinIO), with CLI and scheduled blob garbage collection. Ships as
  a single static binary.
- Organizations with `owner`/`member`/`viewer` roles: viewers read private org modules;
  members read and push/manage org modules; owners also manage the org and membership.
  Unauthorized reads of private modules return `NotFound` without leaking module existence.
  Managed with `protobay org ...`, `buf registry organization ...`, the Web UI, or a small JSON API.
- Scoped bearer-token authentication (`read` or `write` scope, optional per-owner
  restriction) with a bootstrap admin token; `protobay token create|list|revoke` and
  `/settings/tokens` for token lifecycle; optional anonymous read access to public modules.
- Browser-based `buf registry login <host>` via the OAuth2 device flow, approved on a
  built-in verify page with a local password, an active Web UI browser session (reusing
  configured OAuth2 providers like GitHub via a single callback URL), or OpenID Connect;
  optional OIDC/OAuth2 group-to-organization and admin role sync on sign-in.
- Embedded web UI: owners, modules, commits, commit diffs and ref comparisons, labels,
  global module & Protobuf symbol search (`/search`), source browser, SVG dependency graph,
  generated API docs, self-service module/org creation (`/new`) and settings, personal API
  token management (`/settings/tokens`), browser sign-in (local password, API token, OIDC,
  or OAuth2), and light/dark themes. No JavaScript framework or external assets.
- Asynchronous push webhooks (`commit.pushed`, `label.updated`) with HMAC-SHA256 signing,
  exponential backoff retries, and SSRF protection (`protobay webhook create|list|delete`).
- Operations & observability: TLS or plaintext h2c, `/healthz` and `/readyz` probes,
  optional Prometheus `/metrics` endpoint, structured audit logs (`audit=true`), per-user
  write rate limits and quotas, graceful shutdown, Docker Compose stack, Helm chart, and
  prebuilt GitHub Releases / `ghcr.io/tabbyml/protobay` images.

## Limitations

- **No server-side generated SDKs or remote plugins:** protobay serves modules, dependency
  graphs, and compiled FileDescriptorSets, but does not run remote codegen plugins or host
  generated language packages (npm, Maven, Go module proxy, etc.). Run `buf generate`
  locally against modules fetched from the registry.
- **Synthesized B4 digests:** B4 digests are synthesized by the server and are
  self-consistent only; they are not byte-compatible with buf.build's B4 values. Modern
  `buf` does not upload the workspace `buf.yaml`/`buf.lock`, so the server cannot
  reconstruct buf.build's exact B4 inputs; it generates them and the resulting digest is
  meaningful only within this registry.
- **Fixed organization roles:** organizations have three fixed roles (`viewer`, `member`,
  `owner`); there are no teams or custom RBAC roles.
- **Stateless Web UI sessions:** Web UI sessions are stateless signed cookies; sign-out
  revokes a session only in the serving process, so with several replicas (or after a
  restart) a copied cookie stays valid until it expires (`webui.session_ttl`). Deactivating
  the user ends all sessions immediately.
- **Per-process throttling:** failed-login lockouts (5 attempts / 15m lockout shared across
  `/login` and `/oauth2/device/verify`) and per-user write rate limits
  (`registry.write_rate_limit`) are tracked in memory per process rather than shared across
  replicas; place the registry behind a rate-limiting proxy when exposed to the internet.
- **Single-writer scheduled blob GC:** `storage.gc_interval` has no distributed lock or
  leader election; when running multiple replicas against shared storage, enable
  `storage.gc_interval` on at most one replica, or leave it `0s` and run `protobay blob gc`
  from a single scheduled job.

## Requirements

- Go 1.26 or newer (to build from source).
- The [`buf`](https://github.com/bufbuild/buf) CLI (to interact with the registry).

## Quickstart

Download a prebuilt static binary from [GitHub Releases](https://github.com/TabbyML/protobay/releases),
pull `ghcr.io/tabbyml/protobay`, or build from source. To build from source, prepare a
database, create an admin user and token, then start the server:

```sh
git clone https://github.com/TabbyML/protobay.git
cd protobay

make build                       # produces bin/protobay (or: go build -o bin/protobay ./cmd/protobay)

cp config.example.yaml protobay.yaml
./bin/protobay migrate --config protobay.yaml                       # apply DB migrations
./bin/protobay user create admin --admin --config protobay.yaml     # create the admin user
./bin/protobay token create --user admin --config protobay.yaml     # prints the token once
```

Start the server, passing the token as the bootstrap admin token:

```sh
PROTOBAY_ADMIN_TOKEN=<token-from-above> ./bin/protobay serve --config protobay.yaml
```

With no `--config`, the server runs on its built-in defaults (`:8080`, data in `./data`).
Open <http://localhost:8080/> for the web UI.

### CLI commands

All commands except `serve` and `version` talk to the metadata store directly (they do not
need a running server), so run them with the same `--config`/`PROTOBAY_*` settings as the server.
Flags may appear before or after positional arguments.

```
protobay serve    [--config <path>]                              start the registry server
protobay migrate  [--config <path>]                              apply database migrations
protobay version                                                 print the version

protobay user create <name> [--admin] [--config <path>]          create a user
protobay user list [--json] [--config <path>]                    USERNAME, ID, ADMIN, DEACTIVATED, CREATED, UPDATED
protobay user set-password <name> --password-stdin \
     [--config <path>]                                       set the device-login password
protobay user deactivate <name> [--config <path>]                deactivate a user
protobay user activate <name> [--config <path>]                  reactivate a user
protobay user delete <name> --yes [--config <path>]              delete a user and their owned data
protobay user reap --older-than <duration> [--dry-run] [--yes] \
     [--grace <duration>] [--config <path>]                  reap idle non-admin users and run blob GC

protobay token create --user <name> [--note <text>] \
     [--expires <duration>] [--scope read|write] \
     [--owner <owner-name>] [--config <path>]                mint a token (printed once)
protobay token list --user <name> [--config <path>]              ID, NOTE, SCOPE, CREATED, EXPIRES, LAST_USED
protobay token revoke <token-id> [--user <name>] [--config <path>]
                                                             delete a token (--user checks ownership)

protobay org create <name> [--owner <username>] \
     [--description <text>] [--config <path>]                create an organization
protobay org member add <org> <username> \
     [--role viewer|member|owner] [--config <path>]          add or change a member (default member)
protobay org member remove <org> <username> [--config <path>]    remove a member
protobay org member list <org> [--config <path>]                 USERNAME, ROLE, ADDED

protobay webhook create --owner <owner> [--module <module>] \
     --url <url> [--secret <secret>] \
     [--events commit.pushed,label.updated] [--config <path>] register a push webhook
protobay webhook list --owner <owner> [--module <module>] \
     [--config <path>]                                       ID, MODULE, EVENTS, ACTIVE, URL, CREATED
protobay webhook delete <id> [--config <path>]               delete a webhook

protobay blob gc [--dry-run] [--grace <duration>] [--yes] \
     [--config <path>]                                       delete unreferenced blobs
```

Token lifecycle example (including scoped read-only or owner-restricted CI tokens):

```sh
./bin/protobay token create --user alice --note ci-reader --scope read --owner platform --config protobay.yaml
./bin/protobay token list --user alice --config protobay.yaml
# ID                                NOTE       SCOPE            CREATED               EXPIRES  LAST_USED
# 01a22dc4efc473ff9b79651278fcdfe3  ci-reader  read (platform)  2026-01-02T10:00:00Z  never    2026-01-03T08:15:00Z
./bin/protobay token revoke 01a22dc4efc473ff9b79651278fcdfe3 --user alice --config protobay.yaml
# revoked token 01a22dc4efc473ff9b79651278fcdfe3
```

A revoked token is rejected immediately; `buf` reports that the token is invalid. Tokens
default to `--scope write` across all owners accessible to the user; pass `--scope read` for
read-only pulls/builds and `--owner <owner-name>` to restrict the token to a single user or
organization namespace.

Blob garbage collection example:

```sh
./bin/protobay blob gc --dry-run --config protobay.yaml   # report unreferenced blobs
./bin/protobay blob gc --yes --config protobay.yaml       # delete them
```

`blob gc` lists every blob in the blob store, scans the metadata store for referenced digests
(every commit file plus the synthesized v1 `buf.yaml`/`buf.lock`), and deletes blobs that are
unreferenced and older than the grace window (`storage.gc_grace`, default `24h`, override with
`--grace`). The window protects blobs uploaded by an in-flight commit that has not been recorded
yet. `--dry-run` reports the plan without deleting; a real run prints the plan and needs `--yes`
or an interactive `y` confirmation.

To run the same garbage collector automatically inside `protobay serve`, set
`storage.gc_interval` (for example `6h`; default `0s` disables scheduled GC). Each pass logs
the scanned/deleted counts, bytes reclaimed, and status via structured logs, and stops cleanly
on shutdown. Scheduled GC assumes a single writer (no distributed lock): with multiple replicas,
enable it on at most one replica or run `protobay blob gc` from an external scheduler.

Idle-user reaping example:

```sh
./bin/protobay user reap --older-than 30d --dry-run --config protobay.yaml   # preview idle users
./bin/protobay user reap --older-than 30d --yes --config protobay.yaml       # delete them and run blob GC
```

`user reap` finds non-admin users whose most recent activity (account creation/update, token
creation or last use, or commits on their modules or authored by them) is strictly older than
`--older-than` (accepts Go durations such as `720h` or day suffixes such as `30d`). Admin
users are never reaped, and any user whose commits are depended on by another owner's module
is skipped rather than aborting the pass. `--dry-run` lists candidates and totals without
deleting; a real run requires `--yes` and chains into blob GC using `--grace` (defaulting to
`storage.gc_grace`) to reclaim orphaned blobs.

### Health endpoints

```sh
curl http://localhost:8080/healthz   # 200 "ok" when the process is alive
curl http://localhost:8080/readyz    # 200 "ok", or 503 naming any failing check
```

`/readyz` checks the metadata store and the blob store (2s timeout each).

## TLS and h2c

By default the server listens on `:8080` and serves plaintext HTTP/1.1 plus unencrypted
HTTP/2 (h2c) when `server.h2c` is `true`. This is intended for running behind a
TLS-terminating reverse proxy (nginx, Caddy, Traefik) that forwards prior-knowledge h2c to
the registry.

To serve TLS directly, set both `cert_file` and `key_file`:

```yaml
server:
  public_host: "registry.example.com"
  tls:
    cert_file: /etc/protobay/tls.crt
    key_file: /etc/protobay/tls.key
```

The server then serves HTTPS with HTTP/1.1 and HTTP/2 negotiated via ALPN. `cert_file` and
`key_file` must be set together, or `config.Validate` rejects the configuration.

`server.public_host` **must** be exactly the host:port that `buf` dials. Module names are
`<public_host>/<owner>/<module>`, and the value is also embedded in the v1 `buf.yaml`/`buf.lock`
files the server synthesizes, so a mismatch breaks digest verification.

The `buf` CLI uses `https://` unless its own app configuration disables TLS. When testing
against a self-signed certificate, point `buf` at the CA:

```sh
SSL_CERT_FILE=/path/to/ca.pem buf push --create
```

## Using with the `buf` CLI

1. Name your module in `buf.yaml` using `<public_host>/<owner>/<module>`:

   ```yaml
   version: v2
   modules:
     - path: proto
       name: localhost:8080/acme/weather
   ```

2. Log in. Either use the browser-based device flow (see
   [Device login](#device-login-passwords-and-oidc)):

   ```sh
   buf registry login localhost:8080
   ```

   or pass a token printed by `protobay token create`:

   ```sh
   echo "$BSR_TOKEN" | buf registry login localhost:8080 --token-stdin
   ```

   The token is stored in `~/.netrc`. You can also pass it via the `BUF_TOKEN` environment
   variable instead of logging in.

3. Push a module. `--create` creates it on first push; visibility defaults to private, so
   pass `--create-visibility public` for a public module:

   ```sh
   buf push --create --create-visibility public
   ```

4. Resolve and pin dependencies in `buf.lock`:

   ```sh
   buf dep update
   ```

5. Export a module's files:

   ```sh
   buf export localhost:8080/acme/weather:main --output=./exported
   ```

6. Check for breaking changes against the registry's default label:

   ```sh
   buf breaking . --against-registry
   ```

## Cross-Registry Dependencies

Local modules hosted on `protobay` can depend on modules published on configured upstream
BSR-compatible registries (such as `buf.build` or a sibling `protobay` instance). Enable
`registry.upstreams` and list each allowed upstream host explicitly:

```yaml
registry:
  upstreams:
    enabled: true
    allow_private_ips: false        # SSRF protection; keep false in production
    fetch_timeout: 30s
    max_commit_bytes: 33554432      # 32 MiB per fetched commit
    max_dep_depth: 16
    offline: false                  # true serves only already-cached external commits
    registries:
      - host: "buf.build"
        scheme: "https"
        token_env: "BUF_TOKEN"      # optional bearer token for private/rate-limited upstreams
```

When a client pushes a module referencing an external dependency (via
`buf.registry.module.v1beta1.UploadService`), `protobay` checks the host against
`registry.upstreams.registries`, fetches the commit and its transitive external closure,
recomputes and verifies every B5 digest locally, and caches the metadata and file blobs in
its own stores. Subsequent `GetFileDescriptorSet`, `GetGraph`, and Web UI dependency graph
views work offline from the local cache without contacting the upstream again, while `buf`
consumers resolve local modules from `protobay` and external modules from the upstream
registry reported in `GraphService`. Note that the official `buf` CLI restricts federated
`buf push` dependencies to `buf.build` and the target registry by default (custom upstream
hosts are accepted by `protobay` over `v1beta1.UploadService` when allowlisted).

## Push webhooks

`protobay` can deliver asynchronous HTTP `POST` webhooks when commits are pushed
(`commit.pushed`) or labels are moved (`label.updated`). Register webhooks per owner (all
modules under that owner) or for a single module:

```sh
./bin/protobay webhook create --owner platform --url https://ci.example.com/protobay \
  --secret "$WEBHOOK_SECRET" --events commit.pushed,label.updated --config protobay.yaml
./bin/protobay webhook list --owner platform --config protobay.yaml
./bin/protobay webhook delete <webhook-id> --config protobay.yaml
```

Each delivery sends a JSON payload (`event`, `timestamp`, `registry`, `owner`, `module`,
`commit_id`, `b5_digest`, optional `label`, `actor`) with headers `X-Protobay-Event`,
`X-Protobay-Delivery`, and — when a secret is set — `X-Protobay-Signature-256`
(`sha256=<hex>` HMAC-SHA256 of the raw body). Deliveries run on a bounded background worker
pool with up to 3 attempts (exponential backoff on network/5xx errors) and block
loopback/private/link-local IP targets by default (override with
`webhooks.allow_private_ips: true` only for trusted internal runners).

## Observability: Metrics and audit logs

- **Prometheus `/metrics`:** set `server.metrics_enabled: true` (or
  `PROTOBAY_SERVER_METRICS_ENABLED=true`). By default `/metrics` is served on the main
  listener; set `server.metrics_addr` (for example `127.0.0.1:9090`) to expose it on a
  separate internal address. Exported metrics: `protobay_rpc_requests_total`,
  `protobay_rpc_duration_seconds`, `protobay_write_rate_limited_total`,
  `protobay_blob_gc_runs_total`, and `protobay_blob_gc_reclaimed_bytes_total`.
- **Structured audit logs:** mutating security and governance actions (token creation and
  revocation, organization and membership changes, module/label mutations, and device-login
  approvals) emit structured `Info`-level log records with `audit=true`, `actor`, `action`,
  `target`, and `outcome`. Set `log.format: "json"` for log aggregation pipelines.

## Organizations and access control

Every module belongs to an owner: a user or an organization. Owner names share one
namespace, and these names are reserved: `api`, `oauth2`, `static`, `healthz`, `readyz`,
`metrics`, `buf`, `admin-api`, `login`, `logout`, `settings`, `new`, `search`. Unauthorized
reads of private modules return `NotFound` so callers cannot distinguish missing modules
from private ones.

| Who | Public module | Private module | Push / labels / create module |
|---|---|---|---|
| Anonymous | read if `auth.allow_anonymous_read` | — | — |
| Any user | read | — | own user namespace only |
| Org `viewer` | read | read org modules | — (read-only) |
| Org `member` | read | read org modules | org modules |
| Org `owner` | read | read org modules | org modules, plus manage members and the org |
| Admin | read | read all | everything |

For public playgrounds or shared registries where only curated schemas should appear publicly,
set `registry.restrict_public_to_admins: true` (or `PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS=true`).
When enabled, non-admin users can still create and update private modules, while creating public
modules or changing a module's visibility to public requires admin privileges.

Create an organization and manage members with the CLI:

```sh
./bin/protobay org create platform --owner alice --description "Platform team" --config protobay.yaml
./bin/protobay org member add platform bob --config protobay.yaml               # role member
./bin/protobay org member add platform dave --role viewer --config protobay.yaml
./bin/protobay org member add platform carol --role owner --config protobay.yaml
./bin/protobay org member list platform --config protobay.yaml
./bin/protobay org member remove platform bob --config protobay.yaml
```

Any signed-in user can also create an organization with `buf` and becomes its owner:

```sh
buf registry organization create localhost:8080/platform
```

Members then push org modules as usual (`name: localhost:8080/platform/<module>` in
`buf.yaml`, `buf push --create`). Removing a member revokes their access immediately.

### Membership JSON API

Authenticated with `Authorization: Bearer <token>`. Reading requires read access; changes
require an org owner or an admin. A non-admin cannot remove or demote the last owner.

```sh
# List members
curl -H "Authorization: Bearer $TOKEN" https://registry.example.com/api/v1/orgs/platform/members
# {"members":[{"username":"alice","user_id":"...","role":"owner","create_time":"..."}]}

# Add or change a member (role "viewer", "member", or "owner")
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"role":"member"}' https://registry.example.com/api/v1/orgs/platform/members/bob

# Remove a member (204 No Content)
curl -X DELETE -H "Authorization: Bearer $TOKEN" https://registry.example.com/api/v1/orgs/platform/members/bob
```

Errors are JSON, e.g. `{"code":"permission_denied","message":"..."}` with HTTP 400, 401,
403, 404, 409, 412 or 500.

## Device login, passwords, and OIDC

`buf registry login <host>` (without `--token-stdin`) runs the OAuth2 device authorization
flow against `/oauth2/device/*`: `buf` opens
`https://<public_host>/oauth2/device/verify?user_code=XXXX-XXXX` in a browser (and prints
the URL), the user signs in and approves, and `buf` stores the issued token in `~/.netrc`.
Tokens issued this way are listed by `protobay token list` with the note
`device login: <client>` and expire after `auth.device_flow.token_ttl` (default 90 days).

The verify page accepts a local password, an active Web UI session, or SSO. When the Web UI
is enabled and you are already signed in, `/oauth2/device/verify` recognizes your browser
session cookie and displays a CSRF-protected **Approve device login** confirmation without
re-entering credentials. When you are not signed in and `auth.oauth2` providers are
configured, `/oauth2/device/verify` renders **Sign in with \<Name\>** links that route
through `/login/oauth2/<id>/start?next=/oauth2/device/verify?user_code=...` and return
directly to the verification page after establishing the Web UI session. Because this reuses
the Web UI OAuth2 flow, providers that allow only a single callback URL (such as GitHub OAuth
Apps) need only `https://<public_host>/login/oauth2/<id>/callback` registered — no separate
device-flow callback is required.

To use a local password on the verify page, set one per user:

```sh
echo 'a long passphrase' | ./bin/protobay user set-password alice --password-stdin --config protobay.yaml
```

Passwords must be at least 8 characters and are stored as PBKDF2-SHA256 hashes
(600,000 iterations). Disable the device flow with `auth.device_flow.enabled: false`.

Optionally, add "Sign in with SSO" via any OpenID Connect provider:

```yaml
auth:
  oidc:
    issuer: "https://accounts.example.com"          # must be https://
    client_id: "protobay"
    client_secret: ""                                # prefer PROTOBAY_AUTH_OIDC_CLIENT_SECRET
    redirect_url: ""                                 # default https://<public_host>/oauth2/device/oidc/callback
    username_claim: "preferred_username"
    auto_create_users: false
```

Register `https://<public_host>/oauth2/device/oidc/callback` as the redirect URI for the
device flow. When the Web UI is enabled, "Sign in with SSO" also appears on `/login`; register
`https://<public_host>/login/oidc/callback` as an additional redirect URI. The `username_claim`
from the provider's userinfo endpoint is mapped to an existing protobay user; with
`auto_create_users: true`, unknown users are created on first sign-in. The Web UI flow uses the
authorization code flow with PKCE and protects its callback with a signed `state` bound to a
cookie; it issues the same browser session as password and token sign-in.

### OAuth2 providers (GitHub, GitLab, Gitea)

Providers that expose a plain OAuth2 authorization code (no OIDC discovery, no `id_token`)
can sign in to the Web UI through `auth.oauth2`, a list of provider definitions. Each
provider gets a **Sign in with <name>** button on `/login` and a pair of routes
`/login/oauth2/<id>/start` and `/login/oauth2/<id>/callback`. The callback
(`https://<public_host>/login/oauth2/<id>/callback`) must be registered as the OAuth app's
redirect URI. The callback is protected with the same signed `state` + double-submit cookie
as the OIDC flow, and PKCE is used when `pkce: true`.

GitHub is the built-in preset, so a provider with `id: github` needs only the OAuth app
credentials. GitHub has no OIDC discovery and its `GET https://api.github.com/user` JSON
exposes `login` (the username) and `id` (the numeric, stable account id):

```yaml
auth:
  oauth2:
    - id: github
      client_id: "Iv1..."
      client_secret: ""        # prefer the env var or a secret file
      auto_create_users: true   # one-click sign-up for new playground users
```

Any other provider (GitLab, Gitea, a custom service) sets the same fields explicitly; the
only preset is `github`. The full field list is:

```yaml
auth:
  oauth2:
    - id: gitlab
      name: GitLab
      client_id: ""
      client_secret: ""
      authorization_endpoint: https://gitlab.example.com/oauth/authorize
      token_endpoint: https://gitlab.example.com/oauth/token
      userinfo_endpoint: https://gitlab.example.com/api/v4/user
      scopes: [read_user]
      username_claim: username   # default "username"
      subject_claim: id          # default "sub"; the stable account id
      pkce: true                 # default false
      auto_create_users: false
```

Endpoints must be `https://` (http is allowed only for `localhost`/`127.0.0.1` for tests),
and provider `id`s must be non-empty and unique. `username_claim` is mapped to an existing
protobay user and validated against the same owner-name rule as OIDC; with
`auto_create_users: true`, unknown users are created on first sign-in. Each external account
is stored as `(provider, subject)`, so a returning user always resolves to the same protobay
account and two providers cannot claim the same username. Set
`auto_create_users: true` on a playground to allow one-click sign-up.

### Group-to-organization & admin role sync

Both `auth.oidc` and each entry in `auth.oauth2` support optional group-to-organization and
admin role reconciliation on sign-in. Leave `groups_claim` empty (the default) to keep group
sync disabled.

```yaml
auth:
  oidc:
    issuer: "https://accounts.example.com"
    client_id: "protobay"
    client_secret: ""
    groups_claim: "groups"
    admin_groups: ["protobay-admins"]
    org_group_map:
      eng-all: "acme:viewer"
      eng-devs: "acme:member"
      eng-platform: "acme:owner"
    sync_remove_unlisted: false
```

- When `groups_claim` is set, protobay extracts string-slice group names from the OIDC ID token
  and userinfo claims (or the OAuth2 userinfo JSON). For the GitHub OAuth2 preset, setting
  `groups_claim: "github_orgs"` (or `"teams"`) fetches `GET /user/orgs` with the user's access
  token and uses their GitHub organization login names as groups (and automatically adds the
  `read:org` scope when `scopes` is left at the preset default).
- When `admin_groups` is non-empty, matching users are promoted to admin; if
  `sync_remove_unlisted: true` and no group matches, they are demoted. When `admin_groups` is
  empty, admin status is never changed.
- For `org_group_map`, the highest matching role (`owner` > `member` > `viewer`) per mapped
  organization is upserted (missing mapped organizations are auto-created). When
  `sync_remove_unlisted: true`, memberships in organizations appearing in `org_group_map` are
  removed if the user no longer belongs to any matching group; organizations not listed in
  `org_group_map` are never touched.

## Web UI

When `webui.enabled` is `true` (the default), the server serves an embedded web UI at `/`
(schema pushes remain via `buf push`, while browsing, search, diffs, and account/org/module
management work directly in the browser):

| Path | Page |
|---|---|
| `/` | organizations, most recently created modules, and your own modules when signed in (plus the user directory for admins) |
| `/search` | global search across readable modules and compiled Protobuf symbols (packages, services, RPCs, messages, enums) |
| `/new` | self-service creation of new modules and organizations (signed-in users) |
| `/<owner>` | an owner's modules (and members, for organizations) |
| `/<org>/settings` | organization description and member role management (`viewer`/`member`/`owner`) |
| `/<owner>/<module>` | overview: README, license, file list, and `buf.yaml` dependency snippets |
| `/<owner>/<module>/settings` | module metadata, default label, visibility, deprecation, and deletion |
| `/<owner>/<module>/commits`, `/labels`, `/labels/<label>` | commit and label history |
| `/<owner>/<module>/commits/<commitID>/diff`, `/compare/<base>...<head>` | unified commit diff and ref comparison viewer |
| `/<owner>/<module>/files/<ref>/<path>` | source browser; append `?raw=1` for the raw file |
| `/<owner>/<module>/docs/<ref>` | API docs: services, RPCs, messages, enums, and comments |
| `/<owner>/<module>/deps/<ref>` | dependency graph (SVG) and dependency tree |
| `/settings/tokens` | self-service scoped API token creation and revocation (signed-in users) |

`<ref>` is a label name or commit ID. Set `webui.title` to rename the site. The top bar
includes global search, a light/dark theme toggle, a quick `+` button for `/new`, and a user
menu for profile, tokens, and sign-out.

### Signing in

`/login` signs in with a username and local password (set with
`protobay user set-password <username>`) or with an API token (a `protobay_` token or the bootstrap
admin token). Set `auth.disable_password_login: true` (or
`PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN=true`) for OAuth-only mode: `/login` and
`/oauth2/device/verify` then hide and reject password sign-in, showing only configured
OIDC/OAuth2 providers (and Web UI session approval on device verify). When `auth.oidc` is
configured, a **Sign in with SSO** link is shown as well.
When `auth.oauth2` providers are configured, each gets a **Sign in with <name>** button
(for example **Sign in with GitHub**).
Signed-in users also see the private modules they can read — their own, their
organizations', or all of them for admins — marked with a **Private** badge, including docs,
files, commits, labels, and dependency graphs. Anonymous visitors and users without access
get the same 404 page as for a module that does not exist, and private modules never appear
in their listings. With `auth.allow_anonymous_read: false`, unauthenticated requests are
redirected (303) to `/login`. `Authorization` headers are ignored on web UI pages; only the
session cookie counts. Sign out from the user menu in the header.

The session is a stateless `HttpOnly`, `SameSite=Lax` cookie (`Secure` when the server
terminates TLS or the request arrived over TLS) holding the user ID and expiry, signed with
HMAC-SHA256; it never contains a password or token. The user is re-checked on every request,
so deactivating a user ends their sessions. Sign-in and sign-out forms are protected by signed
CSRF tokens and `Sec-Fetch-Site` checks, and pages served to signed-in users are sent with
`Cache-Control: no-store`. Sessions last `webui.session_ttl`. Set `webui.session_secret`
(at least 32 bytes, for example `openssl rand -hex 32`) so sessions survive restarts and are
accepted by every replica; when empty, a random key is generated at startup.

### API tokens (`/settings/tokens`)

Signed-in users can manage their own personal access tokens from the **Tokens** link in the
user menu (`/settings/tokens`). Unauthenticated visitors are redirected (303) to `/login`.

- **Create token:** enter an optional note, choose a scope (`write` or `read`), optionally
  restrict the token to a specific owner (your own namespace or an organization you belong
  to), and pick an expiration (24 hours, 7 days, 30 days, 90 days, 1 year, or never). The
  raw `protobay_…` token is displayed **once** alongside a ready-to-copy
  `echo '<token>' | buf registry login <public_host> --token-stdin` command.
- **List & revoke:** the page lists only the signed-in user's own tokens (ID, note, scope,
  created, expiration, last used; token hashes are never exposed) with a CSRF-protected
  **Revoke** button per token. Ownership is verified on revoke so a user cannot revoke
  another user's token.
- All `/settings/tokens` responses carry `Cache-Control: no-store`, and form submissions
  validate both the session-bound CSRF token and `Sec-Fetch-Site`.

## Storage backends

### PostgreSQL

SQLite is the default and needs no setup. To use PostgreSQL for metadata:

```yaml
storage:
  metadata:
    backend: "postgres"
    dsn: ""   # prefer PROTOBAY_STORAGE_METADATA_DSN
```

```sh
export PROTOBAY_STORAGE_METADATA_DSN='postgres://protobay:secret@db.example.com:5432/protobay?sslmode=require&pool_max_conns=10'
./bin/protobay migrate --config protobay.yaml     # prints: migrated postgres db.example.com/protobay
```

Migrations also run automatically when the server starts, and are safe with several
replicas starting at once. Several replicas can share one database; writes are serialized
in the database.

### S3, Cloudflare R2, and MinIO

Module files can be stored in any S3-compatible bucket instead of `<data_dir>/blobs`:

```yaml
storage:
  blobs:
    backend: "s3"
    s3:
      bucket: "protobay-blobs"
      region: "us-east-1"       # "auto" for Cloudflare R2
      endpoint: ""              # empty for AWS; see below
      use_path_style: false     # true for MinIO
      prefix: ""                # optional, e.g. "registry/"
      access_key_id: ""         # empty: AWS default credential chain
      secret_access_key: ""     # prefer PROTOBAY_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY
```

- **AWS S3:** set `bucket` and `region`; credentials come from the default chain
  (environment, shared config, instance/task role) unless keys are set.
- **Cloudflare R2:** `region: "auto"`,
  `endpoint: "https://<account-id>.r2.cloudflarestorage.com"`, plus an R2 API token's
  access key ID and secret.
- **MinIO:** `endpoint: "http://minio:9000"`, `use_path_style: true`, plus the access keys.

The bucket must already exist. Objects are written as `<prefix>shake256/<xx>/<digest>`
and are immutable. `/readyz` checks that the bucket is reachable.

With PostgreSQL metadata and S3 blobs the server keeps no local state, so `storage.data_dir`
is not used.

## Running multiple replicas

With shared storage the server is stateless, so you can run several replicas behind a load
balancer. No sticky sessions are required.

- Use PostgreSQL (`storage.metadata.backend: "postgres"`) rather than a shared SQLite file:
  SQLite does not support concurrent writers across hosts.
- Use S3 or another shared blob store (`storage.blobs.backend: "s3"`) rather than a per-host
  filesystem.
- Set the **same** `webui.session_secret` (at least 32 bytes, for example
  `openssl rand -hex 32`) on every replica. Web UI sessions are stateless cookies signed with
  this key; when it is empty each process generates a random key, so cookies issued by one
  replica are rejected by another and restarts sign users out.
- Scheduled blob GC (`storage.gc_interval`) assumes a single writer (no distributed lock or
  leader election): enable it on at most one designated replica, or leave it `0s` and run
  `protobay blob gc` from a single external cron/job.

## Configuration

`protobay` reads an optional YAML file with `--config <path>` and overlays `PROTOBAY_*` environment
variables. Precedence is: built-in defaults < YAML file < environment variables.

A fully commented example lives in [`config.example.yaml`](config.example.yaml).

| Key | Default | Environment variable | Description |
|---|---|---|---|
| `server.addr` | `":8080"` | `PROTOBAY_SERVER_ADDR` | Listen address. |
| `server.public_host` | `"localhost:8080"` | `PROTOBAY_SERVER_PUBLIC_HOST` | Host:port used in module names and synthesized v1 files. |
| `server.h2c` | `true` | `PROTOBAY_SERVER_H2C` | Serve unencrypted HTTP/2 when TLS is off. |
| `server.tls.cert_file` | `""` | `PROTOBAY_SERVER_TLS_CERT_FILE` | TLS certificate path. |
| `server.tls.key_file` | `""` | `PROTOBAY_SERVER_TLS_KEY_FILE` | TLS private key path. |
| `server.shutdown_timeout` | `15s` | `PROTOBAY_SERVER_SHUTDOWN_TIMEOUT` | Graceful shutdown budget. |
| `server.max_request_bytes` | `67108864` | `PROTOBAY_SERVER_MAX_REQUEST_BYTES` | Maximum request body size in bytes. |
| `server.metrics_enabled` | `false` | `PROTOBAY_SERVER_METRICS_ENABLED` | Expose Prometheus `/metrics` endpoint. |
| `server.metrics_addr` | `""` | `PROTOBAY_SERVER_METRICS_ADDR` | Dedicated TCP listen address for `/metrics`; empty mounts `/metrics` on the main server when enabled. |
| `storage.data_dir` | `"./data"` | `PROTOBAY_STORAGE_DATA_DIR` | Directory for the database and `blobs/`. |
| `storage.sqlite_path` | `""` | `PROTOBAY_STORAGE_SQLITE_PATH` | Database path; empty means `<data_dir>/protobay.db`. |
| `storage.gc_interval` | `0s` | `PROTOBAY_STORAGE_GC_INTERVAL` | Periodic blob GC interval in `serve`; `0s` disables scheduled GC (single-writer only). |
| `storage.gc_grace` | `24h` | `PROTOBAY_STORAGE_GC_GRACE` | Grace window protecting recent unreferenced blobs from GC. |
| `storage.metadata.backend` | `"sqlite"` | `PROTOBAY_STORAGE_METADATA_BACKEND` | `sqlite` or `postgres`. |
| `storage.metadata.dsn` | `""` | `PROTOBAY_STORAGE_METADATA_DSN` | PostgreSQL DSN/URL; required for `postgres`. |
| `storage.blobs.backend` | `"fs"` | `PROTOBAY_STORAGE_BLOBS_BACKEND` | `fs` (`<data_dir>/blobs`) or `s3`. |
| `storage.blobs.s3.bucket` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_BUCKET` | Bucket; required for `s3`. |
| `storage.blobs.s3.region` | `"us-east-1"` | `PROTOBAY_STORAGE_BLOBS_S3_REGION` | Region (`auto` for R2). |
| `storage.blobs.s3.endpoint` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_ENDPOINT` | Custom endpoint for S3-compatible services. |
| `storage.blobs.s3.use_path_style` | `false` | `PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE` | Path-style addressing (MinIO). |
| `storage.blobs.s3.prefix` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_PREFIX` | Object key prefix. |
| `storage.blobs.s3.access_key_id` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_ACCESS_KEY_ID` | Static access key; empty uses the AWS default chain. |
| `storage.blobs.s3.secret_access_key` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY` | Static secret key; set together with the access key. |
| `auth.admin_username` | `"admin"` | `PROTOBAY_AUTH_ADMIN_USERNAME` | Bootstrap admin username. |
| `auth.admin_token` | `""` | `PROTOBAY_ADMIN_TOKEN` | Bootstrap admin token (compared in constant time, never stored). |
| `auth.allow_anonymous_read` | `true` | `PROTOBAY_AUTH_ALLOW_ANONYMOUS_READ` | Allow unauthenticated reads of public modules (and the web UI). |
| `auth.disable_password_login` | `false` | `PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN` | Disable username/password sign-in on `/login` and `/oauth2/device/verify` (OAuth-only mode). |
| `auth.device_flow.enabled` | `true` | `PROTOBAY_AUTH_DEVICE_FLOW_ENABLED` | Serve the OAuth2 device flow for `buf registry login`. |
| `auth.device_flow.code_ttl` | `10m` | `PROTOBAY_AUTH_DEVICE_FLOW_CODE_TTL` | Lifetime of a device/user code. |
| `auth.device_flow.poll_interval` | `5s` | `PROTOBAY_AUTH_DEVICE_FLOW_POLL_INTERVAL` | Minimum client polling interval. |
| `auth.device_flow.token_ttl` | `2160h` | `PROTOBAY_AUTH_DEVICE_FLOW_TOKEN_TTL` | Lifetime of device-login tokens; `0s` never expires. |
| `auth.oidc.issuer` | `""` | `PROTOBAY_AUTH_OIDC_ISSUER` | OIDC issuer URL; empty disables OIDC. |
| `auth.oidc.client_id` | `""` | `PROTOBAY_AUTH_OIDC_CLIENT_ID` | OIDC client ID. |
| `auth.oidc.client_secret` | `""` | `PROTOBAY_AUTH_OIDC_CLIENT_SECRET` | OIDC client secret. |
| `auth.oidc.redirect_url` | `""` | `PROTOBAY_AUTH_OIDC_REDIRECT_URL` | Device-flow callback URL; empty means `https://<public_host>/oauth2/device/oidc/callback`. The Web UI callback is always `https://<public_host>/login/oidc/callback`. |
| `auth.oidc.username_claim` | `"preferred_username"` | `PROTOBAY_AUTH_OIDC_USERNAME_CLAIM` | Userinfo claim mapped to the protobay username. |
| `auth.oidc.auto_create_users` | `false` | `PROTOBAY_AUTH_OIDC_AUTO_CREATE_USERS` | Create unknown users on first OIDC sign-in. |
| `auth.oidc.groups_claim` | `""` | `PROTOBAY_AUTH_OIDC_GROUPS_CLAIM` | ID token / userinfo claim containing the user's groups; empty disables group sync. |
| `auth.oidc.admin_groups` | `[]` | – | IdP groups whose members are granted admin privileges on sign-in (YAML only). |
| `auth.oidc.org_group_map` | `{}` | – | Map of IdP group name to `"<org>:<role>"` (`viewer`, `member`, or `owner`; YAML only). |
| `auth.oidc.sync_remove_unlisted` | `false` | `PROTOBAY_AUTH_OIDC_SYNC_REMOVE_UNLISTED` | Remove memberships from orgs managed by `org_group_map` (and demote admin when `admin_groups` is set) when no group matches. |
| `auth.oauth2` | `[]` | – | Generic OAuth2 provider list for the web UI. Configured in YAML only; see [OAuth2 providers](#oauth2-providers-github-gitlab-gitea). |
| `registry.validate_on_upload` | `false` | `PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD` | Compile uploaded modules and reject invalid ones. |
| `registry.restrict_public_to_admins` | `false` | `PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS` | Restrict creating public modules or publishing modules as public to admins. |
| `registry.write_rate_limit.requests` | `0` | `PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_REQUESTS` | Per-user fixed-window mutating RPC limit per window; `0` disables rate limiting. |
| `registry.write_rate_limit.window` | `"1m"` | `PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_WINDOW` | Fixed counting window for `write_rate_limit.requests`. |
| `registry.quotas.max_modules_per_user` | `0` | `PROTOBAY_REGISTRY_QUOTAS_MAX_MODULES_PER_USER` | Maximum user-owned modules per account (`0` = unlimited; orgs unaffected). |
| `registry.quotas.max_stored_bytes_per_user` | `0` | `PROTOBAY_REGISTRY_QUOTAS_MAX_STORED_BYTES_PER_USER` | Maximum distinct commit file bytes across a user's modules (`0` = unlimited). |
| `registry.upstreams.enabled` | `false` | `PROTOBAY_REGISTRY_UPSTREAMS_ENABLED` | Enable opt-in cross-registry upstream dependency fetching and local caching. |
| `registry.upstreams.allow_private_ips` | `false` | `PROTOBAY_REGISTRY_UPSTREAMS_ALLOW_PRIVATE_IPS` | Allow dialing private/loopback IPs for upstreams; keep `false` in production (SSRF protection). |
| `registry.upstreams.fetch_timeout` | `"30s"` | `PROTOBAY_REGISTRY_UPSTREAMS_FETCH_TIMEOUT` | Per-RPC timeout when fetching from an upstream registry. |
| `registry.upstreams.max_commit_bytes` | `33554432` | `PROTOBAY_REGISTRY_UPSTREAMS_MAX_COMMIT_BYTES` | Maximum uncompressed file bytes accepted for one fetched external commit (32 MiB). |
| `registry.upstreams.max_dep_depth` | `16` | `PROTOBAY_REGISTRY_UPSTREAMS_MAX_DEP_DEPTH` | Maximum transitive external dependency traversal depth. |
| `registry.upstreams.offline` | `false` | `PROTOBAY_REGISTRY_UPSTREAMS_OFFLINE` | Serve only already-cached external commits without outbound upstream calls. |
| `registry.upstreams.registries` | `[]` | – | Allowlisted upstream registries (configured in YAML only; see [Cross-Registry Dependencies](#cross-registry-dependencies)). |
| `webui.enabled` | `true` | `PROTOBAY_WEBUI_ENABLED` | Serve the web UI at `/`. |
| `webui.title` | `"protobay"` | `PROTOBAY_WEBUI_TITLE` | Web UI site title. |
| `webui.session_ttl` | `"12h"` | `PROTOBAY_WEBUI_SESSION_TTL` | Lifetime of a web UI sign-in session. |
| `webui.session_secret` | `""` | `PROTOBAY_WEBUI_SESSION_SECRET` | Key (≥ 32 bytes) signing web UI session cookies; empty = random per start. |
| `webhooks.allow_private_ips` | `false` | `PROTOBAY_WEBHOOKS_ALLOW_PRIVATE_IPS` | Allow webhook deliveries to loopback/private/link-local IPs; keep `false` in production (SSRF protection). |
| `webhooks.timeout` | `"10s"` | `PROTOBAY_WEBHOOKS_TIMEOUT` | Per-attempt HTTP request timeout for webhook deliveries. |
| `log.level` | `"info"` | `PROTOBAY_LOG_LEVEL` | One of `debug`, `info`, `warn`, `error`. |
| `log.format` | `"text"` | `PROTOBAY_LOG_FORMAT` | One of `text`, `json`. |

## Docker

Build and run the image. It runs as a non-root user, listens on `8080`, keeps state in the
`/data` volume, and defaults to `serve --config /etc/protobay/config.yaml` with
`PROTOBAY_STORAGE_DATA_DIR=/data`.

```sh
make docker-build

docker run --rm -p 8080:8080 \
  -v protobay-data:/data \
  -e PROTOBAY_ADMIN_TOKEN=secret \
  protobay:latest
```

Migrations run automatically when the server opens the database, so a fresh volume is ready
on first start. To create users/tokens inside the container, run the same image with a
subcommand, for example:

```sh
docker run --rm -v protobay-data:/data protobay:latest user create admin --admin
```

If you bind-mount a host directory instead of a named volume, make sure it is writable by
the image's non-root user.

### Deployment options

- **Docker Compose (PostgreSQL + MinIO + Caddy):** see [`examples/deploy/docker-compose/`](examples/deploy/docker-compose/) for a turnkey multi-container stack with automatic TLS and `h2c` proxying.
- **Kubernetes (Helm):** see [`charts/protobay/`](charts/protobay/) for a minimal Helm chart wired to PostgreSQL, S3-compatible blobs, health probes, and `h2c` Ingress.
- **DigitalOcean Droplet (systemd + Caddy + backups):** see [docs/deploy.md](docs/deploy.md) (with ready-to-use unit and proxy configs in [examples/deploy/digitalocean/](examples/deploy/digitalocean/)).
- **Prebuilt releases:** tagged releases (`v*`) publish static `linux`/`darwin` (`amd64`/`arm64`) archives via GoReleaser and multi-arch container images to `ghcr.io/tabbyml/protobay`.

## Backup and restore

With the default backends, all persistent state lives under `storage.data_dir`:

- `protobay.db` — SQLite database, plus `protobay.db-wal` and `protobay.db-shm` in WAL mode.
- `blobs/` — content-addressed blob store for module files and synthesized v1 files.

To back up, either stop the server and copy the whole data directory, or take a consistent
database snapshot with `sqlite3 protobay.db ".backup backup.db"` and copy `blobs/` separately.

With PostgreSQL, back up the database with `pg_dump`; with S3, rely on bucket versioning or
replication. Blobs are immutable and content-addressed, so a blob backup taken after the
database backup is always consistent with it.

## Development

```sh
make build         # bin/protobay
make test          # unit tests (go test ./...)
make test-race     # unit tests with the race detector
make vet           # go vet, including the e2e package
make install-buf   # installs the pinned buf CLI (v1.75.0)
make e2e           # go test -tags e2e -v ./test/e2e/...
make docker-build  # build the container image
make clean
```

The e2e suite builds `protobay`, starts it with TLS on a random `localhost:<port>` using a
throwaway CA, and drives the real `buf` CLI (`$BUF_BIN`, else `buf` on `PATH`) with an
isolated `HOME`, netrc, and cache. It covers push/dependency/export flows, organizations
and RBAC, the membership API, token revocation, the OAuth2 device flow (including a real
`buf registry login`), the web UI, and the S3 blob backend (against an in-process S3 mock).
It skips when `buf` is not installed.

PostgreSQL tests (the metadata store contract suite and an e2e variant) skip unless
`PROTOBAY_TEST_POSTGRES_DSN` is set. Each test creates and drops its own schema. With Docker:

```sh
make postgres-up                 # starts postgres:17 on 127.0.0.1:5432 and prints the DSN
export PROTOBAY_TEST_POSTGRES_DSN='postgres://protobay:protobay@127.0.0.1:5432/protobay?sslmode=disable'
make test-postgres e2e-postgres
make postgres-down
```

## Architecture

```
cmd/protobay/                CLI entrypoint: serve | migrate | user | token | org | webhook | blob | version
internal/audit/              Structured security & governance audit log events
internal/auth/               Principals, bearer interceptor, scoped tokens, RBAC, group sync, bootstrap
internal/blobgc/             Shared blob garbage collector (scan, grace window, delete, periodic loop)
internal/compiler/           protocompile wrapper producing FileDescriptorSets
internal/config/             Config struct, YAML loading, PROTOBAY_* env overrides, defaults, Validate()
internal/connectapi/         ConnectRPC handlers (v1 & v1beta1) and proto <-> registry translation
internal/deviceflow/         OAuth2 device flow, verify page, passwords, OIDC
internal/digest/             SHAKE256 manifest and B4/B5 digest computation
internal/httpapi/            JSON API (/api/v1/): organization membership
internal/loginthrottle/      In-process failed-login lockout shared by Web UI and device flow
internal/metrics/            Prometheus /metrics text exposition registry and ConnectRPC interceptor
internal/oauth2/             Generic OAuth2 authorization-code client (GitHub preset) and identity linking
internal/oidc/               OpenID Connect discovery, code exchange, userinfo, user provisioning
internal/registry/           Domain service: upload, resolution, graph, download, labels, orgs
internal/server/             HTTP server, TLS/h2c, health & metrics endpoints, graceful shutdown
internal/storage/            Storage interfaces, record types, sentinel errors, pagination helpers
internal/storage/blobfs/     Content-addressed blob store on the local filesystem
internal/storage/blobs3/     S3-compatible blob store (+ s3mock, an in-memory S3 for tests)
internal/storage/sqlite/     SQLite metadata store with embedded migrations
internal/storage/postgres/   PostgreSQL metadata store with embedded migrations
internal/storage/storetest/  Shared MetadataStore contract test suite
internal/upstream/           Cross-registry upstream fetcher, SSRF protection, singleflight cache
internal/webhooks/           Asynchronous push webhook dispatcher, HMAC-SHA256 signing, SSRF protection
internal/webui/              Embedded web UI, search, commit diff viewer, self-service settings, API docs
internal/writethrottle/      Per-user fixed-window write rate limiter
test/e2e/                    End-to-end tests driving the real buf CLI
```

Data flows from `cmd/protobay` into the Connect handlers (`connectapi`), the JSON API
(`httpapi`) and the web UI (`webui`), which all call the `registry` domain service;
`registry` depends on `storage`, `digest`, `auth`, and `compiler`. `deviceflow` talks to
`storage` and `auth` directly. `config` and `digest` are leaf packages with no internal
dependencies.
