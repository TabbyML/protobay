# CLI, Web UI & API Reference

Complete reference for the `protobay` CLI, `buf` CLI workflows, embedded Web UI routes,
supported Buf ConnectRPC services, and HTTP/JSON endpoints.

For server configuration, storage backends, SSO, and hardening, see
[`docs/configuration.md`](configuration.md).

## Contents

- [`protobay` CLI reference](#protobay-cli-reference)
  - [`serve`, `migrate`, and `version`](#serve-migrate-and-version)
  - [Authentication: `user` and `token` commands](#authentication-user-and-token-commands)
  - [`org` commands](#org-commands)
  - [`webhook` commands](#webhook-commands)
  - [`blob` commands](#blob-commands)
- [Using with the `buf` CLI](#using-with-the-buf-cli)
- [Web UI routes](#web-ui-routes)
- [Supported Buf ConnectRPC services](#supported-buf-connectrpc-services)
- [HTTP & JSON API endpoints](#http--json-api-endpoints)
  - [Organization membership JSON API](#organization-membership-json-api)
  - [OAuth2 device flow endpoints](#oauth2-device-flow-endpoints)
  - [Health & metrics endpoints](#health--metrics-endpoints)
- [Architecture](#architecture)

---

## `protobay` CLI reference

All commands except `serve` and `version` talk to the metadata store (and blob store, for
`blob gc` / `user reap`) directly — they do not require a running server. Pass the same
`--config <path>` and/or `PROTOBAY_*` environment variables that `protobay serve` uses.
Flags may appear before or after positional arguments.

```text
protobay serve    [--config <path>]                              start the registry server
protobay migrate  [--config <path>]                              apply database migrations
protobay version                                                 print the version

protobay user create <name> [--admin] [--config <path>]          create a user
protobay user list [--json] [--config <path>]                    USERNAME, ID, ADMIN, DEACTIVATED, CREATED, UPDATED
protobay user set-password <name> --password-stdin \
     [--config <path>]                                           set the local / device-login password
protobay user deactivate <name> [--config <path>]                deactivate a user
protobay user activate <name> [--config <path>]                  reactivate a user
protobay user delete <name> --yes [--config <path>]              delete a user and their owned data
protobay user reap --older-than <duration> [--dry-run] [--yes] \
     [--grace <duration>] [--config <path>]                      reap idle non-admin users and run blob GC

protobay token create --user <name> [--note <text>] \
     [--expires <duration>] [--scope read|write] \
     [--owner <owner-name>] [--config <path>]                    mint a token (printed once)
protobay token list --user <name> [--config <path>]              ID, NOTE, SCOPE, CREATED, EXPIRES, LAST_USED
protobay token revoke <token-id> [--user <name>] [--config <path>]
                                                                 delete a token (--user checks ownership)

protobay org create <name> [--owner <username>] \
     [--description <text>] [--config <path>]                    create an organization
protobay org member add <org> <username> \
     [--role viewer|member|owner] [--config <path>]              add or change a member (default member)
protobay org member remove <org> <username> [--config <path>]    remove a member
protobay org member list <org> [--config <path>]                 USERNAME, ROLE, ADDED

protobay webhook create --owner <owner> [--module <module>] \
     --url <url> [--secret <secret>] \
     [--events commit.pushed,label.updated] [--config <path>]    register a push webhook
protobay webhook list --owner <owner> [--module <module>] \
     [--config <path>]                                           ID, MODULE, EVENTS, ACTIVE, URL, CREATED
protobay webhook delete <id> [--config <path>]                   delete a webhook

protobay blob gc [--dry-run] [--grace <duration>] [--yes] \
     [--config <path>]                                           delete unreferenced blobs
```

### `serve`, `migrate`, and `version`

```sh
cp config.example.yaml protobay.yaml
protobay migrate --config protobay.yaml                          # apply DB migrations (also runs automatically on serve)
PROTOBAY_ADMIN_TOKEN=<secret> protobay serve --config protobay.yaml
protobay version
```

With no `--config`, `protobay serve` listens on `:8080` and stores SQLite metadata and blobs
under `./data`.

### Authentication: `user` and `token` commands

#### User commands

```sh
protobay user create admin --admin --config protobay.yaml
protobay user list --config protobay.yaml                        # add --json for JSON output
echo 'a long passphrase' | protobay user set-password alice --password-stdin --config protobay.yaml
protobay user deactivate alice --config protobay.yaml
protobay user activate alice --config protobay.yaml
protobay user delete alice --yes --config protobay.yaml
```

- Passwords must be at least 8 characters (stored as PBKDF2-SHA256, 600,000 iterations).
  Changing a password or deactivating/deleting a user revokes their active Web UI sessions.
- **Reaping idle users (`user reap`):**

  ```sh
  protobay user reap --older-than 30d --dry-run --config protobay.yaml   # preview idle users
  protobay user reap --older-than 30d --yes --config protobay.yaml       # delete them and run blob GC
  ```

  `user reap` finds non-admin users whose most recent activity (account creation/update,
  token creation or last use, or commits on their modules or authored by them) is strictly
  older than `--older-than` (accepts Go durations such as `720h` or day suffixes such as
  `30d`). Admin users are never reaped, and any user whose commits are depended on by
  another owner's module is skipped rather than aborting the pass. `--dry-run` lists
  candidates without deleting; a real run requires `--yes` and chains into blob GC using
  `--grace` (defaulting to `storage.gc_grace`) to reclaim orphaned blobs.

#### Token commands

```sh
protobay token create --user alice --note ci-reader --scope read --owner platform --config protobay.yaml
protobay token list --user alice --config protobay.yaml
# ID                                NOTE       SCOPE            CREATED               EXPIRES  LAST_USED
# 01a22dc4efc473ff9b79651278fcdfe3  ci-reader  read (platform)  2026-01-02T10:00:00Z  never    2026-01-03T08:15:00Z
protobay token revoke 01a22dc4efc473ff9b79651278fcdfe3 --user alice --config protobay.yaml
# revoked token 01a22dc4efc473ff9b79651278fcdfe3
```

- Tokens default to `--scope write` across all owners accessible to the user. Pass
  `--scope read` for read-only pulls/builds and `--owner <owner-name>` to restrict the token
  to a single user or organization namespace.
- The raw `protobay_...` secret is printed once at creation time. A revoked token is
  rejected immediately.

### `org` commands

```sh
protobay org create platform --owner alice --description "Platform team" --config protobay.yaml
protobay org member add platform bob --config protobay.yaml               # default role: member
protobay org member add platform dave --role viewer --config protobay.yaml
protobay org member add platform carol --role owner --config protobay.yaml
protobay org member list platform --config protobay.yaml
protobay org member remove platform bob --config protobay.yaml
```

Any signed-in user can also create an organization directly via `buf` and becomes its owner:

```sh
buf registry organization create localhost:8080/platform
```

Removing a member revokes their access immediately. See
[Organizations & RBAC](configuration.md#organizations-rbac--scoped-api-tokens) for the role
permissions matrix.

### `webhook` commands

```sh
protobay webhook create --owner platform --url https://ci.example.com/protobay \
  --secret "$WEBHOOK_SECRET" --events commit.pushed,label.updated --config protobay.yaml
protobay webhook list --owner platform --config protobay.yaml
protobay webhook delete <webhook-id> --config protobay.yaml
```

Pass `--module <module>` to scope a webhook to a single module rather than all modules under
`--owner`. See [Push webhooks](configuration.md#push-webhooks) for payload schema, HMAC
headers, retries, and SSRF protection.

### `blob` commands

```sh
protobay blob gc --dry-run --config protobay.yaml   # report unreferenced blobs
protobay blob gc --yes --config protobay.yaml       # delete them
```

`blob gc` lists every blob in the blob store, scans the metadata store for referenced
digests (every commit file plus synthesized v1 `buf.yaml`/`buf.lock`), and deletes blobs
that are unreferenced and older than the grace window (`storage.gc_grace`, default `24h`,
override with `--grace`). The grace window protects blobs uploaded by an in-flight commit
not yet recorded in metadata. `--dry-run` prints the plan without deleting; a real run needs
`--yes` or an interactive `y` confirmation.

To run GC automatically inside `protobay serve`, configure `storage.gc_interval` (see
[Hardening & maintenance](configuration.md#hardening--maintenance)).

---

## Using with the `buf` CLI

1. **Declare your module in `buf.yaml`** using `<public_host>/<owner>/<module>`:

   ```yaml
   version: v2
   modules:
     - path: proto
       name: localhost:8080/acme/weather
   ```

2. **Authenticate** via browser device flow (see
   [Device login](configuration.md#device-login-buf-registry-login)) or with a token:

   ```sh
   # Browser-based OAuth2 device flow
   buf registry login localhost:8080

   # Or non-interactive token login (writes ~/.netrc)
   echo "$BSR_TOKEN" | buf registry login localhost:8080 --token-stdin
   ```

   You can also pass `BUF_TOKEN` in the environment instead of logging in, and check your
   active identity with `buf registry whoami localhost:8080`.

3. **Push a module** (`--create` creates it on first push; visibility defaults to private):

   ```sh
   buf push --create --create-visibility public
   ```

4. **Resolve and pin dependencies** in `buf.lock`:

   ```sh
   buf dep update
   ```

5. **Build, export, or check breaking changes**:

   ```sh
   buf build localhost:8080/acme/weather -o /tmp/weather.binpb
   buf export localhost:8080/acme/weather:main --output=./exported
   buf breaking . --against-registry
   ```

> **Note:** When testing against a self-signed TLS certificate, pass
> `SSL_CERT_FILE=/path/to/ca.pem` to `buf`.

---

## Web UI routes

When `webui.enabled` is `true` (the default), `protobay` serves an embedded Web UI at `/`
with zero JavaScript framework or external assets. `<ref>` accepts either a label name or a
commit ID.

| Path | Description |
|---|---|
| `/` | Organizations, most recently created modules, your own modules when signed in (plus user directory for admins) |
| `/search` | Global search across readable modules and compiled Protobuf symbols (packages, services, RPCs, messages, enums) |
| `/new` | Self-service creation of modules and organizations (signed-in users) |
| `/login` | Sign in with local password, API token, OIDC, or OAuth2 |
| `/logout` | CSRF-protected sign-out (revokes server-side session) |
| `/login/oidc/start`, `/login/oidc/callback` | Web UI OpenID Connect sign-in flow |
| `/login/oauth2/<id>/start`, `/login/oauth2/<id>/callback` | Web UI OAuth2 sign-in flow (reused by device verify) |
| `/settings/tokens` | Self-service scoped API token creation (`write`/`read`, optional owner & TTL) and revocation |
| `/<owner>` | Owner's modules (and member list, for organizations) |
| `/<org>/settings` | Organization description and member role management (`viewer`/`member`/`owner`) |
| `/<owner>/<module>` | Module overview: README, license, file list, and `buf.yaml` dependency snippets |
| `/<owner>/<module>/settings` | Module metadata, default label, visibility, deprecation, and deletion |
| `/<owner>/<module>/commits` | Commit history |
| `/<owner>/<module>/labels`, `/<owner>/<module>/labels/<label>` | Label list (ordered by `update_time`) and label history |
| `/<owner>/<module>/commits/<commitID>/diff` | Unified diff viewer for a commit |
| `/<owner>/<module>/compare/<base>...<head>` | Unified diff comparison between two refs |
| `/<owner>/<module>/files/<ref>/<path>` | Source browser; append `?raw=1` for raw file contents |
| `/<owner>/<module>/docs/<ref>` | Generated Protobuf API docs (services, RPCs, messages, enums, comments) |
| `/<owner>/<module>/deps/<ref>` | Dependency graph (SVG) and dependency tree |

Signed-in users see private modules they can read marked with a **Private** badge. Anonymous
visitors and unauthorized users receive a 404 for private modules and never see them in
listings or search results.

---

## Supported Buf ConnectRPC services

`protobay` serves the following ConnectRPC services over **Connect**, **gRPC**, and
**gRPC-Web** protocols (registered in `internal/connectapi/routes.go`):

| Package | Service | Purpose |
|---|---|---|
| `buf.alpha.registry.v1alpha1` | `AuthnService` | Legacy CLI authentication check |
| `buf.registry.owner.v1` | `OwnerService` | Owner lookup by ID or name |
| `buf.registry.owner.v1` | `UserService` | Current user lookup (`GetCurrentUser` / `buf registry whoami`) |
| `buf.registry.owner.v1` | `OrganizationService` | Organization create/get/list/update/delete |
| `buf.registry.module.v1` | `UploadService` | Module commit upload (B5 SHAKE256 digests) |
| `buf.registry.module.v1` | `ModuleService` | Module CRUD and visibility/deprecation settings |
| `buf.registry.module.v1` | `CommitService` | Commit lookup and history |
| `buf.registry.module.v1` | `LabelService` | Label lookup, creation, and `update_time`-ordered listing |
| `buf.registry.module.v1` | `GraphService` | Dependency graph traversal |
| `buf.registry.module.v1` | `DownloadService` | Module file download (`buf dep update`, `buf export`) |
| `buf.registry.module.v1` | `ResourceService` | Resource ref resolution |
| `buf.registry.module.v1` | `FileDescriptorSetService` | Server-side compiled `FileDescriptorSet` generation |
| `buf.registry.module.v1beta1` | `UploadService` | Cross-registry uploads (`registry.upstreams`) |
| `buf.registry.module.v1beta1` | `ModuleService` | Legacy v1beta1 module metadata |
| `buf.registry.module.v1beta1` | `CommitService` | Legacy v1beta1 commits (synthesized B4 digests) |
| `buf.registry.module.v1beta1` | `LabelService` | Legacy v1beta1 labels |
| `buf.registry.module.v1beta1` | `GraphService` | Legacy v1beta1 dependency graphs |
| `buf.registry.module.v1beta1` | `DownloadService` | Legacy v1beta1 downloads |
| `buf.registry.module.v1beta1` | `ResourceService` | Legacy v1beta1 resource resolution |

---

## HTTP & JSON API endpoints

### Organization membership JSON API

Mounted at `/api/v1/` and authenticated with `Authorization: Bearer <token>`. Reading
requires read access; changes require an org `owner` or a server admin. A non-admin cannot
remove or demote the last owner of an organization.

| Method & Path | Description |
|---|---|
| `GET /api/v1/orgs/{org}/members` | List organization members and roles |
| `PUT /api/v1/orgs/{org}/members/{username}` | Add or update a member (`{"role":"viewer"\|"member"\|"owner"}`) |
| `DELETE /api/v1/orgs/{org}/members/{username}` | Remove a member (`204 No Content`) |

Examples:

```sh
# List members
curl -H "Authorization: Bearer $TOKEN" \
  https://registry.example.com/api/v1/orgs/platform/members
# {"members":[{"username":"alice","user_id":"...","role":"owner","create_time":"..."}]}

# Add or update a member
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"role":"member"}' \
  https://registry.example.com/api/v1/orgs/platform/members/bob

# Remove a member (204 No Content)
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  https://registry.example.com/api/v1/orgs/platform/members/bob
```

Errors return JSON such as `{"code":"permission_denied","message":"..."}` with HTTP status
`400`, `401`, `403`, `404`, `409`, `412`, or `500`.

### OAuth2 device flow endpoints

Mounted at `/oauth2/` when `auth.device_flow.enabled` is `true` (default):

| Method & Path | Description |
|---|---|
| `POST /oauth2/device/registration` | Dynamic client registration for `buf registry login` |
| `POST /oauth2/device/authorization` | Issue device code and user verification code |
| `POST /oauth2/device/token` | Poll for issued bearer token |
| `GET`, `POST /oauth2/device/verify` | Browser verification & approval page |
| `GET /oauth2/device/oidc/start`, `/oauth2/device/oidc/callback` | Device-flow OIDC authentication |

### Health & metrics endpoints

| Method & Path | Description |
|---|---|
| `GET /healthz` | Liveness probe (`200 "ok"` while process is alive) |
| `GET /readyz` | Readiness probe (`200 "ok"`, or `503` naming any failing metadata/blob check; 2s timeout each) |
| `GET /metrics` | Prometheus text exposition when `server.metrics_enabled: true` (on main listener or dedicated `server.metrics_addr`) |

---

## Architecture

```text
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
(`httpapi`), and the Web UI (`webui`), which all call the `registry` domain service;
`registry` depends on `storage`, `digest`, `auth`, and `compiler`. `deviceflow` talks to
`storage` and `auth` directly. `config` and `digest` are leaf packages with no internal
dependencies.
