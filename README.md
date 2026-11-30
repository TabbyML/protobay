# protobuf-registry

A self-hosted [Buf Schema Registry](https://buf.build/docs/bsr) (BSR) server written in Go,
compatible with the official [`buf`](https://github.com/bufbuild/buf) CLI.

`protobuf-registry` (binary name `pbsr`) provides the core BSR workflows — module
push/pull, dependency resolution, and FileDescriptorSet generation — against your own
infrastructure, while remaining a drop-in target for `buf` clients.

- Repository: <https://github.com/icycodes/protobuf-registry>
- License: Apache-2.0 (see [LICENSE](LICENSE))

## Features

- BSR-compatible ConnectRPC surface (Connect, gRPC, and gRPC-Web) for module upload,
  resolution, download, labels, graph traversal, and FileDescriptorSet generation.
- Works with the official `buf` CLI: `buf registry login`, `buf push`, `buf dep update`,
  `buf export`, and `buf breaking`.
- B5 (SHAKE256) module digests computed byte-for-byte the same way as `buf`, so clients
  verify digests locally. Legacy v1beta1 B4 digests are synthesized on the server.
- Pure-Go storage: SQLite metadata store (`modernc.org/sqlite`, no cgo) plus a
  content-addressed filesystem blob store. Ships as a single static binary.
- Bearer-token authentication with a bootstrap admin token; optional anonymous read
  access to public modules.
- TLS, or plaintext h2c (HTTP/1.1 + unencrypted HTTP/2) for TLS-terminating reverse proxies.
- `/healthz` and `/readyz` endpoints and graceful shutdown.

## Limitations

- The OAuth2 device flow (`/oauth2/device/*`) is not implemented. Log in with
  `buf registry login <host> --token-stdin`.
- Cross-registry dependencies (for example `buf.build/googleapis`) are not supported; the
  v1beta1 `UploadService` used for legacy federation is not mounted.
- B4 digests are synthesized by the server and are self-consistent only; they are not
  byte-compatible with buf.build's B4 values.
- No organization membership in this version: organization-owned modules can only be
  written by admins.
- No blob garbage collection. Orphaned blobs are harmless and can be cleaned manually.

## Requirements

- Go 1.26 or newer (to build from source).
- The [`buf`](https://github.com/bufbuild/buf) CLI (to interact with the registry).

## Quickstart

Build the binary, prepare a database, create an admin user and token, then start the server.

```sh
git clone https://github.com/icycodes/protobuf-registry.git
cd protobuf-registry

make build                       # produces bin/pbsr (or: go build -o bin/pbsr ./cmd/pbsr)

cp config.example.yaml pbsr.yaml
./bin/pbsr migrate --config pbsr.yaml                       # apply DB migrations
./bin/pbsr user create admin --admin --config pbsr.yaml     # create the admin user
./bin/pbsr token create --user admin --config pbsr.yaml     # prints the token once
```

Start the server, passing the token as the bootstrap admin token:

```sh
PBSR_ADMIN_TOKEN=<token-from-above> ./bin/pbsr serve --config pbsr.yaml
```

With no `--config`, the server runs on its built-in defaults (`:8080`, data in `./data`).

### CLI commands

```
pbsr serve    [--config <path>]                              start the registry server
pbsr migrate  [--config <path>]                              apply database migrations
pbsr user create <name> [--admin] [--config <path>]          create a user
pbsr token create --user <name> [--note <text>] \
     [--expires <duration>] [--config <path>]                mint a token (printed once)
pbsr version                                                 print the version
```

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
    cert_file: /etc/pbsr/tls.crt
    key_file: /etc/pbsr/tls.key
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

2. Log in. The token is the plaintext value printed by `pbsr token create`:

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

## Configuration

`pbsr` reads an optional YAML file with `--config <path>` and overlays `PBSR_*` environment
variables. Precedence is: built-in defaults < YAML file < environment variables.

A fully commented example lives in [`config.example.yaml`](config.example.yaml).

| Key | Default | Environment variable | Description |
|---|---|---|---|
| `server.addr` | `":8080"` | `PBSR_SERVER_ADDR` | Listen address. |
| `server.public_host` | `"localhost:8080"` | `PBSR_SERVER_PUBLIC_HOST` | Host:port used in module names and synthesized v1 files. |
| `server.h2c` | `true` | `PBSR_SERVER_H2C` | Serve unencrypted HTTP/2 when TLS is off. |
| `server.tls.cert_file` | `""` | `PBSR_SERVER_TLS_CERT_FILE` | TLS certificate path. |
| `server.tls.key_file` | `""` | `PBSR_SERVER_TLS_KEY_FILE` | TLS private key path. |
| `server.shutdown_timeout` | `15s` | `PBSR_SERVER_SHUTDOWN_TIMEOUT` | Graceful shutdown budget. |
| `server.max_request_bytes` | `67108864` | `PBSR_SERVER_MAX_REQUEST_BYTES` | Maximum request body size in bytes. |
| `storage.data_dir` | `"./data"` | `PBSR_STORAGE_DATA_DIR` | Directory for the database and `blobs/`. |
| `storage.sqlite_path` | `""` | `PBSR_STORAGE_SQLITE_PATH` | Database path; empty means `<data_dir>/pbsr.db`. |
| `auth.admin_username` | `"admin"` | `PBSR_AUTH_ADMIN_USERNAME` | Bootstrap admin username. |
| `auth.admin_token` | `""` | `PBSR_ADMIN_TOKEN` | Bootstrap admin token (compared in constant time, never stored). |
| `auth.allow_anonymous_read` | `true` | `PBSR_AUTH_ALLOW_ANONYMOUS_READ` | Allow unauthenticated reads of public modules. |
| `registry.validate_on_upload` | `false` | `PBSR_REGISTRY_VALIDATE_ON_UPLOAD` | Compile uploaded modules and reject invalid ones. |
| `log.level` | `"info"` | `PBSR_LOG_LEVEL` | One of `debug`, `info`, `warn`, `error`. |
| `log.format` | `"text"` | `PBSR_LOG_FORMAT` | One of `text`, `json`. |

## Docker

Build and run the image. It runs as a non-root user, listens on `8080`, keeps state in the
`/data` volume, and defaults to `serve --config /etc/pbsr/config.yaml` with
`PBSR_STORAGE_DATA_DIR=/data`.

```sh
make docker-build

docker run --rm -p 8080:8080 \
  -v pbsr-data:/data \
  -e PBSR_ADMIN_TOKEN=secret \
  pbsr:latest
```

Migrations run automatically when the server opens the database, so a fresh volume is ready
on first start. To create users/tokens inside the container, run the same image with a
subcommand, for example:

```sh
docker run --rm -v pbsr-data:/data pbsr:latest user create admin --admin
```

If you bind-mount a host directory instead of a named volume, make sure it is writable by
the image's non-root user.

## Backup and restore

All persistent state lives under `storage.data_dir`:

- `pbsr.db` — SQLite database, plus `pbsr.db-wal` and `pbsr.db-shm` in WAL mode.
- `blobs/` — content-addressed blob store for module files and synthesized v1 files.

To back up, either stop the server and copy the whole data directory, or take a consistent
database snapshot with `sqlite3 pbsr.db ".backup backup.db"` and copy `blobs/` separately.

## Development

```sh
make test          # unit tests (go test ./...)
make vet
make install-buf   # installs the pinned buf CLI (v1.75.0)
make e2e           # go test -tags e2e -v ./test/e2e/...
```

The e2e suite builds `pbsr`, starts it with TLS on a random `localhost:<port>` using a
throwaway CA, and drives the real `buf` CLI (`$BUF_BIN`, else `buf` on `PATH`) with an
isolated `HOME`, netrc, and cache. It skips when `buf` is not installed.

## Architecture

```
cmd/pbsr/                 CLI entrypoint: serve | migrate | user create | token create | version
internal/config/          Config struct, YAML loading, PBSR_* env overrides, defaults, Validate()
internal/digest/          SHAKE256 manifest and B4/B5 digest computation
internal/storage/         Storage interfaces, record types, and sentinel errors
internal/storage/blobfs/  Content-addressed blob store on the local filesystem
internal/storage/sqlite/  SQLite metadata store with embedded migrations
internal/auth/            Principals, bearer interceptor, token minting/hashing, admin bootstrap
internal/registry/        Domain service: upload, resolution, graph, download, labels
internal/compiler/        protocompile wrapper producing FileDescriptorSets
internal/connectapi/      ConnectRPC handlers and proto <-> registry translation
internal/server/          HTTP server, TLS/h2c, health endpoints, graceful shutdown
test/e2e/                 End-to-end tests driving the real buf CLI
```

Data flows from `cmd/pbsr` into the Connect handlers (`connectapi`), which call the
`registry` domain service; `registry` depends on `storage`, `digest`, `auth`, and
`compiler`. `config` and `digest` are leaf packages with no internal dependencies.
