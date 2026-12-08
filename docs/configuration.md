# Configuration & Operations

`protobay` reads an optional YAML file passed via `--config <path>` and overlays `PROTOBAY_*`
environment variables. Precedence is:

```
built-in defaults  <  YAML file  <  PROTOBAY_* environment variables
```

With no `--config`, the server runs on its built-in defaults (`:8080`, data in `./data`).
A fully commented template matching every supported key lives in
[`config.example.yaml`](../config.example.yaml).

## Contents

- [Storage backends](#storage-backends)
- [Running multiple replicas](#running-multiple-replicas)
- [Backup and restore](#backup-and-restore)
- [TLS, h2c, and Docker](#tls-h2c-and-docker)
- [Authentication & SSO](#authentication--sso)
- [Organizations, RBAC & scoped API tokens](#organizations-rbac--scoped-api-tokens)
- [Cross-registry dependencies (`registry.upstreams`)](#cross-registry-dependencies-registryupstreams)
- [Push webhooks](#push-webhooks)
- [Observability: metrics, audit logs & health probes](#observability-metrics-audit-logs--health-probes)
- [Hardening & maintenance](#hardening--maintenance)
- [Environment variable & configuration reference](#environment-variable--configuration-reference)

---

## Storage backends

### SQLite (default)

SQLite (`modernc.org/sqlite`, pure Go with no cgo) is enabled by default and requires no
external database. Data lives under `storage.data_dir` (default `./data`):

- `protobay.db` — SQLite metadata store (override path with `storage.sqlite_path`).
- `blobs/` — content-addressed local filesystem blob store (`storage.blobs.backend: "fs"`).

### PostgreSQL

To store metadata in PostgreSQL:

```yaml
storage:
  metadata:
    backend: "postgres"
    dsn: ""   # prefer PROTOBAY_STORAGE_METADATA_DSN
```

```sh
export PROTOBAY_STORAGE_METADATA_DSN='postgres://protobay:secret@db.example.com:5432/protobay?sslmode=require&pool_max_conns=10'
protobay migrate --config protobay.yaml   # prints: migrated postgres db.example.com/protobay
```

Migrations also run automatically when the server opens the database, and are safe when
several replicas start concurrently. Pool knobs are standard `pgx` DSN parameters.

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
  (environment, shared config, instance/task role) unless static keys are set.
- **Cloudflare R2:** set `region: "auto"`,
  `endpoint: "https://<account-id>.r2.cloudflarestorage.com"`, and an R2 API token's access
  key ID and secret.
- **MinIO:** set `endpoint: "http://minio:9000"`, `use_path_style: true`, and the access keys.

The bucket must already exist. Objects are written as `<prefix>shake256/<xx>/<digest>` and
are immutable. `/readyz` checks that the bucket is reachable. With PostgreSQL metadata and
S3 blobs, the server keeps no local state and `storage.data_dir` is unused.

---

## Running multiple replicas

With shared storage, `protobay` can run multiple stateless replicas behind a load balancer
with no sticky sessions required:

- Use **PostgreSQL** (`storage.metadata.backend: "postgres"`) rather than SQLite, which does
  not support concurrent writers across hosts.
- Use **S3** or another S3-compatible object store (`storage.blobs.backend: "s3"`) rather than
  a per-host filesystem.
- Set the **same** `webui.session_secret` (at least 32 bytes, e.g., `openssl rand -hex 32`)
  on every replica so signed cookies issued by one replica are accepted by every other replica
  and survive restarts. Sessions are also stored in `web_sessions` in the metadata database so
  sign-out, password changes, and user deactivation/deletion revoke sessions immediately across
  all replicas.
- Scheduled blob GC (`storage.gc_interval`) acquires a PostgreSQL advisory lock when backed
  by PostgreSQL so concurrent replicas do not run overlapping sweeps. On non-PostgreSQL stores,
  enable `storage.gc_interval` on at most one instance or run `protobay blob gc` from a single
  external job.

---

## Backup and restore

With the default SQLite + filesystem backends, all persistent state lives under
`storage.data_dir`:

- `protobay.db` — SQLite database (plus `protobay.db-wal` and `protobay.db-shm` in WAL mode).
- `blobs/` — content-addressed blob store for module files and synthesized v1 files.

To back up:

- **SQLite + FS:** stop the server and copy `storage.data_dir`, or take a consistent online
  snapshot with `sqlite3 protobay.db ".backup backup.db"` (or `VACUUM INTO`; see
  [`examples/deploy/digitalocean/README.md`](../examples/deploy/digitalocean/README.md#12-backups)) and copy `blobs/` separately.
- **PostgreSQL + S3:** back up the database with `pg_dump` and rely on S3 bucket versioning
  or replication. Because blobs are immutable and content-addressed, a blob backup taken after
  the database backup is always consistent with it.

---

## TLS, h2c, and Docker

### TLS and h2c

By default the server listens on `:8080` and serves plaintext HTTP/1.1 plus unencrypted
HTTP/2 (`h2c`) when `server.h2c` is `true`. This is designed for running behind a
TLS-terminating reverse proxy (Caddy, nginx, Traefik) that forwards prior-knowledge `h2c` to
`protobay`.

To serve TLS directly, set both `cert_file` and `key_file` together:

```yaml
server:
  public_host: "registry.example.com"
  tls:
    cert_file: /etc/protobay/tls.crt
    key_file: /etc/protobay/tls.key
```

The server then serves HTTPS with HTTP/1.1 and HTTP/2 negotiated via ALPN. Setting only one
of `cert_file` or `key_file` fails validation at startup.

`server.public_host` **must** match the exact `host` (or `host:port`) that `buf` dials.
Module names are `<public_host>/<owner>/<module>`, and the value is embedded in synthesized
v1 `buf.yaml`/`buf.lock` files; a mismatch breaks digest verification.

The `buf` CLI uses `https://` unless its own app configuration disables TLS. When testing
against a self-signed certificate, point `buf` at your CA:

```sh
SSL_CERT_FILE=/path/to/ca.pem buf push --create
```

### Docker container

The published container image (`ghcr.io/tabbyml/protobay:latest`, or built locally with
`make docker-build`) runs as a non-root user, listens on `8080`, keeps state in `/data`,
and defaults to `serve --config /etc/protobay/config.yaml` with
`PROTOBAY_STORAGE_DATA_DIR=/data`:

```sh
docker run --rm -p 8080:8080 \
  -v protobay-data:/data \
  -e PROTOBAY_ADMIN_TOKEN=secret \
  ghcr.io/tabbyml/protobay:latest
```

Migrations run automatically on startup. To run administrative CLI subcommands against the
same volume:

```sh
docker run --rm -v protobay-data:/data \
  ghcr.io/tabbyml/protobay:latest user create admin --admin
```

If you bind-mount a host directory instead of a named volume, ensure it is writable by the
image's non-root user.

---

## Authentication & SSO

### Bootstrap admin, passwords, and anonymous access

- **Bootstrap admin token:** setting `auth.admin_token` (or `PROTOBAY_ADMIN_TOKEN`) ensures
  the `auth.admin_username` user (default `"admin"`) exists with admin privileges on startup.
  The token is compared in constant time before any database lookup and is never stored.
- **Local passwords:** set per user with:

  ```sh
  echo 'a long passphrase' | protobay user set-password alice --password-stdin --config protobay.yaml
  ```

  Passwords must be at least 8 characters and are stored as PBKDF2-SHA256 hashes (600,000
  iterations). Updating a password revokes that user's existing Web UI sessions.
- **OAuth-only mode:** set `auth.disable_password_login: true` (or
  `PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN=true`) to hide and reject username/password sign-in
  on `/login` and `/oauth2/device/verify`, showing only configured OIDC/OAuth2 providers
  (plus Web UI session approval on device verify).
- **Private registries:** set `auth.allow_anonymous_read: false` to block anonymous reads of
  public modules and redirect unauthenticated Web UI visitors (`303`) to `/login`.

### Device login (`buf registry login`)

`buf registry login <host>` (without `--token-stdin`) uses the OAuth2 device authorization
flow (RFC 8628) under `/oauth2/device/*`: `buf` opens
`https://<public_host>/oauth2/device/verify?user_code=XXXX-XXXX` in a browser, the user signs
in and approves, and `buf` saves the issued token to `~/.netrc`.

Tokens issued via device login appear in `protobay token list` with note
`device login: <client>` and expire after `auth.device_flow.token_ttl` (default `2160h` / 90
days; `0s` never expires). Disable the device flow with `auth.device_flow.enabled: false`.

The verify page supports:

1. **Local password** (unless `auth.disable_password_login: true`).
2. **Active Web UI session:** if already signed in to the Web UI, `/oauth2/device/verify`
   recognizes the session cookie and displays a CSRF-protected **Approve device login**
   confirmation without re-entering credentials.
3. **Web UI OAuth2 providers:** when not signed in and `auth.oauth2` providers are
   configured, `/oauth2/device/verify` renders **Sign in with \<Name\>** links routed through
   `/login/oauth2/<id>/start?next=/oauth2/device/verify?user_code=...`. Providers that only
   allow a single callback URL (such as GitHub OAuth Apps) therefore only need
   `https://<public_host>/login/oauth2/<id>/callback` registered.
4. **OIDC SSO** when `auth.oidc` is configured.

### OpenID Connect (OIDC)

Configure any OIDC provider via discovery (`<issuer>/.well-known/openid-configuration`):

```yaml
auth:
  oidc:
    issuer: "https://accounts.example.com"          # must be https:// (http:// localhost only)
    client_id: "protobay"
    client_secret: ""                               # prefer PROTOBAY_AUTH_OIDC_CLIENT_SECRET
    redirect_url: ""                                # default https://<public_host>/oauth2/device/oidc/callback
    username_claim: "preferred_username"
    auto_create_users: false
```

Register these redirect URIs with your identity provider:

- Device flow: `https://<public_host>/oauth2/device/oidc/callback` (or `auth.oidc.redirect_url`)
- Web UI: `https://<public_host>/login/oidc/callback`

`username_claim` from the provider's userinfo endpoint maps to an existing `protobay` user;
with `auto_create_users: true`, unknown users are provisioned on first sign-in. The Web UI
uses authorization code flow with PKCE and protects callbacks with a signed `state` bound to
a double-submit cookie.

### OAuth2 providers (GitHub, GitLab, Gitea)

Providers without OIDC discovery (no `id_token`) can be configured under `auth.oauth2` (YAML
only). Each entry renders a **Sign in with \<name\>** button on `/login` (and on
`/oauth2/device/verify`) using `/login/oauth2/<id>/start` and `/login/oauth2/<id>/callback`.
Register `https://<public_host>/login/oauth2/<id>/callback` as the OAuth app redirect URI.

**GitHub built-in preset:** setting `id: github` fills GitHub's endpoints, scopes
(`read:user`), and claims (`login` / `id`) automatically — only `client_id` and
`client_secret` are required:

```yaml
auth:
  oauth2:
    - id: github
      client_id: "Iv1..."
      client_secret: ""         # configure in a protected YAML file (chmod 0640)
      auto_create_users: true   # optional: one-click sign-up for new users
```

**Generic provider (GitLab, Gitea, custom):** specify endpoints, scopes, and claims
explicitly (`github` is the only preset):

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
      subject_claim: id          # default "sub"; stable account id
      pkce: true                 # default false
      auto_create_users: false
```

Endpoints must use `https://` (`http://` is permitted only for `localhost`/`127.0.0.1`), and
provider `id` values must be non-empty and unique. External accounts are stored as
`(provider, subject)`, so returning users always resolve to the same `protobay` account and
two providers cannot claim the same username.

### Group-to-organization & admin role sync

Both `auth.oidc` and each entry in `auth.oauth2` support reconciling admin status and
organization memberships on sign-in. Leave `groups_claim` empty (the default) to keep sync
disabled.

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

- When `groups_claim` is set, `protobay` reads string-slice group names from the OIDC ID
  token and userinfo claims (or the OAuth2 userinfo JSON). For the GitHub preset, setting
  `groups_claim: "github_orgs"` (or `"teams"`) calls `GET /user/orgs` with the user's access
  token and automatically adds the `read:org` scope when `scopes` is left at the preset
  default.
- When `admin_groups` is non-empty, matching users are promoted to admin; if
  `sync_remove_unlisted: true` and no group matches, they are demoted. When `admin_groups` is
  empty, admin status is never changed.
- For `org_group_map`, the highest matching role (`owner` > `member` > `viewer`) per mapped
  organization is upserted, and missing mapped organizations are auto-created. When
  `sync_remove_unlisted: true`, memberships in organizations listed in `org_group_map` are
  removed if no group matches; organizations outside `org_group_map` are untouched.

### Web UI sessions & security

Web UI sign-in at `/login` accepts a local password, an API token (`protobay_...` or the
bootstrap admin token), OIDC, or OAuth2. `Authorization` headers are ignored on Web UI
routes; only the session cookie counts.

- Sessions use an `HttpOnly`, `SameSite=Lax` cookie (`Secure` when TLS is terminated directly
  or forwarded over HTTPS) signed with HMAC-SHA256 (`webui.session_secret`, ≥ 32 bytes; random
  key at startup if empty).
- Sessions are persisted in `web_sessions` and the user is re-checked on every request, so
  sign-out, password changes, and user deactivation/deletion take effect immediately across
  all replicas.
- Mutating forms validate session-bound CSRF tokens and `Sec-Fetch-Site`, and authenticated
  pages carry `Cache-Control: no-store`.

---

## Organizations, RBAC & scoped API tokens

### Owner namespace & access control

Every module belongs to an owner: either a user or an organization. Users and organizations
share a single namespace, and these names are reserved:

`api`, `oauth2`, `static`, `healthz`, `readyz`, `metrics`, `buf`, `admin-api`, `login`,
`logout`, `settings`, `new`, `search`.

Unauthorized reads of private modules always return `NotFound` without revealing whether the
module exists.

| Principal | Public module | Private module | Push / labels / create module |
|---|---|---|---|
| Anonymous | Read (if `auth.allow_anonymous_read`) | — | — |
| Signed-in user | Read | — | Own user namespace only |
| Org `viewer` | Read | Read org modules | — (read-only) |
| Org `member` | Read | Read org modules | Org modules |
| Org `owner` | Read | Read org modules | Org modules, plus manage org and members |
| Admin | Read | Read all | Everything |

For shared registries or public playgrounds, set `registry.restrict_public_to_admins: true`
so non-admin users can only create and update private modules while admins control public
visibility.

### Scoped API tokens

Personal access tokens (`protobay_...`) can be created via `protobay token create` (see
[CLI reference](cli-and-api.md#token-commands)) or self-service in the Web UI at
`/settings/tokens`:

- **Scopes:** `--scope write` (default) allows reads and pushes; `--scope read` restricts the
  token to read-only pulls, builds, and exports.
- **Owner restriction:** `--owner <owner-name>` restricts a token to a single user or
  organization namespace (ideal for CI pipelines).
- **Expiration & revocation:** pass `--expires <duration>` (or pick 24h / 7d / 30d / 90d / 1y
  / never in `/settings/tokens`). Tokens are displayed once on creation; revoking a token
  takes effect immediately.

---

## Cross-registry dependencies (`registry.upstreams`)

Local modules can depend on modules published on allowlisted upstream BSR-compatible
registries (such as `buf.build` or a sibling `protobay` instance):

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
        scheme: "https"             # "https" (default) or "http"
        token: ""                   # literal bearer token (prefer token_env)
        token_env: "BUF_TOKEN"      # optional env var for private/rate-limited upstreams
        insecure_skip_verify: false # dev only
```

When a client pushes a module referencing an external dependency (via
`buf.registry.module.v1beta1.UploadService`), `protobay` validates the host against
`registry.upstreams.registries`, fetches the commit and its transitive external closure,
recomputes and verifies every B5 digest locally, and caches metadata and blobs in its own
stores. Subsequent `GetFileDescriptorSet`, `GetGraph`, and Web UI dependency views work
offline from cache, while `buf` consumers fetch local modules from `protobay` and external
modules from the upstream reported in `GraphService`.

> **Note:** The official `buf` CLI restricts federated `buf push` dependencies to `buf.build`
> and the target registry by default. Custom upstream hosts are accepted by `protobay` over
> `v1beta1.UploadService` when allowlisted.

---

## Push webhooks

`protobay` delivers asynchronous HTTP `POST` webhooks when commits are pushed
(`commit.pushed`) or labels move (`label.updated`). Register webhooks per owner or per module
with `protobay webhook create` (see [CLI reference](cli-and-api.md#webhook-commands)).

### Configuration

```yaml
webhooks:
  allow_private_ips: false   # SSRF protection; keep false in production
  timeout: 10s               # per-attempt HTTP timeout
```

### Delivery format & headers

Each request sends a JSON body containing:

- `event` (`commit.pushed` or `label.updated`)
- `timestamp`
- `registry`
- `owner`
- `module`
- `commit_id`
- `b5_digest`
- `label` (optional)
- `actor`

Headers included on every delivery:

| Header | Description |
|---|---|
| `X-Protobay-Event` | Event name (`commit.pushed` or `label.updated`) |
| `X-Protobay-Delivery` | Unique delivery ID |
| `X-Protobay-Signature-256` | `sha256=<hex>` HMAC-SHA256 of the raw request body (present when a secret is set) |

Deliveries run on a bounded background worker pool with up to **3 attempts** (exponential
backoff on network/5xx errors) and block loopback, private, and link-local IP addresses by
default (override with `webhooks.allow_private_ips: true` only for trusted internal runners).

---

## Observability: metrics, audit logs & health probes

### Health endpoints

```sh
curl http://localhost:8080/healthz   # 200 "ok" when the process is alive
curl http://localhost:8080/readyz    # 200 "ok", or 503 naming any failing check
```

`/readyz` checks both the metadata store and the blob store (2s timeout each).

### Prometheus `/metrics`

Enable with `server.metrics_enabled: true` (or `PROTOBAY_SERVER_METRICS_ENABLED=true`). By
default `/metrics` is served on the main listener; set `server.metrics_addr` (for example
`127.0.0.1:9090`) to bind it to a dedicated internal address.

Exported metrics:

- `protobay_rpc_requests_total`
- `protobay_rpc_duration_seconds`
- `protobay_write_rate_limited_total`
- `protobay_blob_gc_runs_total`
- `protobay_blob_gc_reclaimed_bytes_total`

### Structured audit logs

Mutating security and governance operations (token creation/revocation, organization and
membership changes, module/label mutations, and device-login approvals) emit structured
`Info`-level logs containing `audit=true`, `actor`, `action`, `target`, and `outcome`. Set
`log.format: "json"` for log aggregation pipelines.

---

## Hardening & maintenance

- **Per-user write rate limits:** set `registry.write_rate_limit.requests` (> 0) and
  `registry.write_rate_limit.window` (default `1m`) to enforce a fixed-window limit on
  mutating RPCs per user. Tracked in memory per process.
- **Per-account quotas:** cap user-owned resources with
  `registry.quotas.max_modules_per_user` and `registry.quotas.max_stored_bytes_per_user`
  (`0` = unlimited; organization-owned modules are unaffected).
- **Upload compilation check:** set `registry.validate_on_upload: true` to compile uploaded
  modules with `protocompile` and reject invalid schemas on push.
- **Public module restriction:** set `registry.restrict_public_to_admins: true` so only admins
  can create or publish public modules.
- **Failed-login throttling:** `/login` and `/oauth2/device/verify` share an in-process
  lockout after **5 failed attempts** for **15 minutes**. Place a rate-limiting proxy in front
  of internet-facing multi-replica deployments.
- **Scheduled blob garbage collection:** set `storage.gc_interval` (e.g. `6h`; default `0s`
  disabled) to periodically delete unreferenced blobs older than `storage.gc_grace` (default
  `24h`, protecting in-flight uploads). Each pass logs scanned/deleted counts, bytes
  reclaimed, and status, and stops cleanly on shutdown. See also
  [`protobay blob gc`](cli-and-api.md#blob-commands).
- **Idle-user reaper:** run `protobay user reap --older-than 30d` (supports `--dry-run`,
  `--yes`, and `--grace`) to remove inactive non-admin accounts and chain into blob GC. Admin
  users and users whose commits are depended on by another owner's module are preserved. See
  [`protobay user reap`](cli-and-api.md#user-commands).

---

## Environment variable & configuration reference

| Key | Default | Environment variable | Description |
|---|---|---|---|
| `server.addr` | `":8080"` | `PROTOBAY_SERVER_ADDR` | Listen address. |
| `server.public_host` | `"localhost:8080"` | `PROTOBAY_SERVER_PUBLIC_HOST` | Host:port used in module names and synthesized v1 files. |
| `server.h2c` | `true` | `PROTOBAY_SERVER_H2C` | Serve unencrypted HTTP/2 when TLS is off. |
| `server.tls.cert_file` | `""` | `PROTOBAY_SERVER_TLS_CERT_FILE` | TLS certificate path. |
| `server.tls.key_file` | `""` | `PROTOBAY_SERVER_TLS_KEY_FILE` | TLS private key path. |
| `server.shutdown_timeout` | `15s` | `PROTOBAY_SERVER_SHUTDOWN_TIMEOUT` | Graceful shutdown budget. |
| `server.max_request_bytes` | `67108864` | `PROTOBAY_SERVER_MAX_REQUEST_BYTES` | Maximum request body size in bytes (64 MiB). |
| `server.metrics_enabled` | `false` | `PROTOBAY_SERVER_METRICS_ENABLED` | Expose Prometheus `/metrics` endpoint. |
| `server.metrics_addr` | `""` | `PROTOBAY_SERVER_METRICS_ADDR` | Dedicated TCP listen address for `/metrics`; empty mounts `/metrics` on the main server when enabled. |
| `storage.data_dir` | `"./data"` | `PROTOBAY_STORAGE_DATA_DIR` | Directory for the SQLite database and `blobs/`. |
| `storage.sqlite_path` | `""` | `PROTOBAY_STORAGE_SQLITE_PATH` | SQLite database path; empty means `<data_dir>/protobay.db`. |
| `storage.gc_interval` | `0s` | `PROTOBAY_STORAGE_GC_INTERVAL` | Periodic blob GC interval in `serve`; `0s` disables scheduled GC. |
| `storage.gc_grace` | `24h` | `PROTOBAY_STORAGE_GC_GRACE` | Grace window protecting recent unreferenced blobs from GC. |
| `storage.metadata.backend` | `"sqlite"` | `PROTOBAY_STORAGE_METADATA_BACKEND` | `sqlite` or `postgres`. |
| `storage.metadata.dsn` | `""` | `PROTOBAY_STORAGE_METADATA_DSN` | PostgreSQL DSN/URL; required for `postgres`. |
| `storage.blobs.backend` | `"fs"` | `PROTOBAY_STORAGE_BLOBS_BACKEND` | `fs` (`<data_dir>/blobs`) or `s3`. |
| `storage.blobs.s3.bucket` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_BUCKET` | Bucket name; required for `s3`. |
| `storage.blobs.s3.region` | `"us-east-1"` | `PROTOBAY_STORAGE_BLOBS_S3_REGION` | Region (`auto` for Cloudflare R2). |
| `storage.blobs.s3.endpoint` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_ENDPOINT` | Custom endpoint for S3-compatible services. |
| `storage.blobs.s3.use_path_style` | `false` | `PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE` | Path-style addressing (MinIO). |
| `storage.blobs.s3.prefix` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_PREFIX` | Object key prefix. |
| `storage.blobs.s3.access_key_id` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_ACCESS_KEY_ID` | Static access key; empty uses the AWS default chain. |
| `storage.blobs.s3.secret_access_key` | `""` | `PROTOBAY_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY` | Static secret key; set together with the access key. |
| `auth.admin_username` | `"admin"` | `PROTOBAY_AUTH_ADMIN_USERNAME` | Bootstrap admin username. |
| `auth.admin_token` | `""` | `PROTOBAY_ADMIN_TOKEN` | Bootstrap admin token (constant-time compare, never stored). |
| `auth.allow_anonymous_read` | `true` | `PROTOBAY_AUTH_ALLOW_ANONYMOUS_READ` | Allow unauthenticated reads of public modules and the Web UI. |
| `auth.disable_password_login` | `false` | `PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN` | Disable username/password sign-in on `/login` and `/oauth2/device/verify` (OAuth-only mode). |
| `auth.device_flow.enabled` | `true` | `PROTOBAY_AUTH_DEVICE_FLOW_ENABLED` | Serve the OAuth2 device flow for `buf registry login`. |
| `auth.device_flow.code_ttl` | `10m` | `PROTOBAY_AUTH_DEVICE_FLOW_CODE_TTL` | Lifetime of a device/user code. |
| `auth.device_flow.poll_interval` | `5s` | `PROTOBAY_AUTH_DEVICE_FLOW_POLL_INTERVAL` | Minimum client polling interval. |
| `auth.device_flow.token_ttl` | `2160h` | `PROTOBAY_AUTH_DEVICE_FLOW_TOKEN_TTL` | Lifetime of device-login tokens; `0s` never expires. |
| `auth.oidc.issuer` | `""` | `PROTOBAY_AUTH_OIDC_ISSUER` | OIDC issuer URL; empty disables OIDC. |
| `auth.oidc.client_id` | `""` | `PROTOBAY_AUTH_OIDC_CLIENT_ID` | OIDC client ID. |
| `auth.oidc.client_secret` | `""` | `PROTOBAY_AUTH_OIDC_CLIENT_SECRET` | OIDC client secret. |
| `auth.oidc.redirect_url` | `""` | `PROTOBAY_AUTH_OIDC_REDIRECT_URL` | Device-flow callback URL; empty means `https://<public_host>/oauth2/device/oidc/callback`. Web UI callback is always `https://<public_host>/login/oidc/callback`. |
| `auth.oidc.username_claim` | `"preferred_username"` | `PROTOBAY_AUTH_OIDC_USERNAME_CLAIM` | Userinfo claim mapped to the `protobay` username. |
| `auth.oidc.auto_create_users` | `false` | `PROTOBAY_AUTH_OIDC_AUTO_CREATE_USERS` | Create unknown users on first OIDC sign-in. |
| `auth.oidc.groups_claim` | `""` | `PROTOBAY_AUTH_OIDC_GROUPS_CLAIM` | ID token / userinfo claim containing the user's groups; empty disables group sync. |
| `auth.oidc.admin_groups` | `[]` | – | IdP groups granted admin privileges on sign-in (YAML only). |
| `auth.oidc.org_group_map` | `{}` | – | Map of IdP group name to `"<org>:<role>"` (`viewer`, `member`, or `owner`; YAML only). |
| `auth.oidc.sync_remove_unlisted` | `false` | `PROTOBAY_AUTH_OIDC_SYNC_REMOVE_UNLISTED` | Remove memberships from orgs managed by `org_group_map` (and demote admin when `admin_groups` is set) when no group matches. |
| `auth.oauth2` | `[]` | – | Generic OAuth2 provider list for the Web UI (YAML only; see [OAuth2 providers](#oauth2-providers-github-gitlab-gitea)). |
| `registry.validate_on_upload` | `false` | `PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD` | Compile uploaded modules and reject invalid ones. |
| `registry.restrict_public_to_admins` | `false` | `PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS` | Restrict creating public modules or publishing modules as public to admins. |
| `registry.write_rate_limit.requests` | `0` | `PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_REQUESTS` | Per-user fixed-window mutating RPC limit per window; `0` disables rate limiting. |
| `registry.write_rate_limit.window` | `"1m"` | `PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_WINDOW` | Fixed counting window for `write_rate_limit.requests`. |
| `registry.quotas.max_modules_per_user` | `0` | `PROTOBAY_REGISTRY_QUOTAS_MAX_MODULES_PER_USER` | Maximum user-owned modules per account (`0` = unlimited; orgs unaffected). |
| `registry.quotas.max_stored_bytes_per_user` | `0` | `PROTOBAY_REGISTRY_QUOTAS_MAX_STORED_BYTES_PER_USER` | Maximum distinct commit file bytes across a user's modules (`0` = unlimited). |
| `registry.upstreams.enabled` | `false` | `PROTOBAY_REGISTRY_UPSTREAMS_ENABLED` | Enable opt-in cross-registry upstream dependency fetching and local caching. |
| `registry.upstreams.allow_private_ips` | `false` | `PROTOBAY_REGISTRY_UPSTREAMS_ALLOW_PRIVATE_IPS` | Allow dialing private/loopback IPs for upstreams; keep `false` in production. |
| `registry.upstreams.fetch_timeout` | `"30s"` | `PROTOBAY_REGISTRY_UPSTREAMS_FETCH_TIMEOUT` | Per-RPC timeout when fetching from an upstream registry. |
| `registry.upstreams.max_commit_bytes` | `33554432` | `PROTOBAY_REGISTRY_UPSTREAMS_MAX_COMMIT_BYTES` | Maximum uncompressed file bytes accepted for one fetched external commit (32 MiB). |
| `registry.upstreams.max_dep_depth` | `16` | `PROTOBAY_REGISTRY_UPSTREAMS_MAX_DEP_DEPTH` | Maximum transitive external dependency traversal depth. |
| `registry.upstreams.offline` | `false` | `PROTOBAY_REGISTRY_UPSTREAMS_OFFLINE` | Serve only already-cached external commits without outbound upstream calls. |
| `registry.upstreams.registries` | `[]` | – | Allowlisted upstream registries (YAML only; see [Cross-registry dependencies](#cross-registry-dependencies-registryupstreams)). |
| `webui.enabled` | `true` | `PROTOBAY_WEBUI_ENABLED` | Serve the embedded Web UI at `/`. |
| `webui.title` | `"protobay"` | `PROTOBAY_WEBUI_TITLE` | Web UI site title. |
| `webui.notice` | `""` | `PROTOBAY_WEBUI_NOTICE` | Optional free-text banner shown at the top of every Web UI page when set; empty shows no banner. |
| `webui.footer_note` | `""` | `PROTOBAY_WEBUI_FOOTER_NOTE` | Optional free-text suffix appended to the Web UI footer; empty adds nothing. |
| `webui.session_ttl` | `"12h"` | `PROTOBAY_WEBUI_SESSION_TTL` | Lifetime of a Web UI sign-in session. |
| `webui.session_secret` | `""` | `PROTOBAY_WEBUI_SESSION_SECRET` | Key (≥ 32 bytes) signing Web UI session cookies; empty = random per start. |
| `webhooks.allow_private_ips` | `false` | `PROTOBAY_WEBHOOKS_ALLOW_PRIVATE_IPS` | Allow webhook deliveries to loopback/private/link-local IPs; keep `false` in production. |
| `webhooks.timeout` | `"10s"` | `PROTOBAY_WEBHOOKS_TIMEOUT` | Per-attempt HTTP request timeout for webhook deliveries. |
| `log.level` | `"info"` | `PROTOBAY_LOG_LEVEL` | One of `debug`, `info`, `warn`, `error`. |
| `log.format` | `"text"` | `PROTOBAY_LOG_FORMAT` | One of `text`, `json`. |
