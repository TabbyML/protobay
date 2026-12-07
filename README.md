<div align="center">

<img src="site/assets/favicon.svg" alt="protobay" width="56" height="56">

# protobay

**Self-hosted Buf Schema Registry in a single Go binary.**

[Website](https://protobay.dev) · [Live Demo](https://demo.protobay.dev) · [Releases](https://github.com/TabbyML/protobay/releases) · [Docs](#documentation)

</div>

<p align="center">
  <a href="https://demo.protobay.dev">
    <img src="site/assets/module.png" alt="protobay Web UI module overview" width="840">
  </a>
  <br>
  <sub>Explore schemas, generated API docs, commit diffs, and dependency graphs in the <a href="https://demo.protobay.dev">live demo</a>.</sub>
</p>

<p align="center">
  <a href="site/assets/brag.mp4">
    <img src="site/assets/brag.jpg" alt="protobay launch video" width="840">
  </a>
  <br>
  <sub>▶️ <a href="site/assets/brag.mp4">Watch the 20-second launch video</a>.</sub>
</p>

## Highlights

- **Drop-in `buf` CLI compatibility** — Full BSR ConnectRPC surface (Connect, gRPC, gRPC-Web) supporting `buf registry login`, `buf push`, `buf dep update`, `buf export`, `buf build`, `buf breaking`, and byte-compatible B5 (SHAKE256) module digests.
- **Single binary, pluggable storage** — Ships as a single static binary with pure-Go SQLite (no cgo) and local filesystem blobs by default, or scales horizontally with PostgreSQL and any S3-compatible store (AWS S3, Cloudflare R2, MinIO) plus CLI and scheduled blob GC.
- **Built-in Web UI** — Browse owners, modules, commits, labels, source files, unified commit diffs & ref comparisons, SVG dependency graphs, generated Protobuf API docs, and global module/symbol search with light/dark themes and zero JS framework dependencies.
- **SSO, RBAC & scoped API tokens** — Browser-based `buf registry login` (OAuth2 device flow), OIDC and generic OAuth2 providers (with built-in GitHub preset), group-to-org and admin role sync, `owner`/`member`/`viewer` org roles, and read/write or owner-scoped API tokens via CLI or `/settings/tokens`.
- **Cross-registry dependencies** — Opt-in `registry.upstreams` support to depend on modules from `buf.build` or sibling BSR-compatible registries with SSRF protection, local B5 digest verification, and offline caching.
- **Push webhooks & observability** — Asynchronous `commit.pushed` and `label.updated` webhooks with HMAC-SHA256 signing and retries, optional Prometheus `/metrics`, structured audit logs (`audit=true`), and `/healthz` / `/readyz` probes.
- **Self-hosting ready** — Direct TLS or plaintext `h2c` behind a reverse proxy, per-user write rate limits and quotas, server-side Web UI sessions, Docker Compose stack, Helm chart, and multi-arch releases on `ghcr.io/tabbyml/protobay`.

## Quick Start

### 1. Run `protobay`

Start a local instance with Docker (persisting state in a named volume):

```sh
docker run -d --name protobay -p 8080:8080 \
  -v protobay-data:/data \
  -e PROTOBAY_ADMIN_TOKEN=dev-admin-secret \
  ghcr.io/tabbyml/protobay:latest
```

Prefer a native binary? Download a static archive from [GitHub Releases](https://github.com/TabbyML/protobay/releases) or install with Go 1.26+:

```sh
go install github.com/TabbyML/protobay/cmd/protobay@latest
PROTOBAY_ADMIN_TOKEN=dev-admin-secret protobay serve
```

Open <http://localhost:8080/> for the Web UI.

### 2. Create a token and log in

Mint a personal access token and authenticate the [`buf`](https://github.com/bufbuild/buf) CLI (or run `buf registry login <host>` for the browser device flow):

```sh
# With Docker:
docker run --rm -v protobay-data:/data ghcr.io/tabbyml/protobay:latest user create acme
docker run --rm -v protobay-data:/data ghcr.io/tabbyml/protobay:latest token create --user acme

# Or with a local binary:
# protobay user create acme && protobay token create --user acme

# Log in with the printed protobay_... token:
echo "<token>" | buf registry login localhost:8080 --token-stdin
```

### 3. Push a module and resolve dependencies

Name your module `<public_host>/<owner>/<module>` in `buf.yaml`:

```yaml
version: v2
modules:
  - path: proto
    name: localhost:8080/acme/weather
```

Then push and consume it with standard `buf` commands:

```sh
buf push --create --create-visibility public
buf dep update
buf breaking . --against-registry
```

> **TLS note:** `buf` uses HTTPS by default. For local HTTPS with automatic certificates, use the [Docker Compose stack](examples/deploy/docker-compose/README.md); for custom certificates, see [TLS and h2c](docs/configuration.md#tls-h2c-and-docker).

## Deployment

- **Docker Compose (PostgreSQL + MinIO + Caddy):** [`examples/deploy/docker-compose/`](examples/deploy/docker-compose/) — turnkey stateless stack with automatic TLS and `h2c` proxying.
- **Kubernetes (Helm):** [`charts/protobay/`](charts/protobay/) — Helm chart wired to PostgreSQL, S3-compatible blobs, probes, and `h2c` Ingress.
- **Single VM + Caddy (systemd + backups):** [`examples/deploy/digitalocean/README.md`](examples/deploy/digitalocean/README.md) — step-by-step runbook with systemd unit, Caddyfile, and online SQLite backup scripts.

## Documentation

| Document | Contents |
|---|---|
| [`docs/configuration.md`](docs/configuration.md) | Storage (SQLite/Postgres, FS/S3), TLS/h2c, SSO (OIDC/OAuth2/GitHub + group sync), scoped tokens, upstreams, webhooks, observability, hardening & env vars |
| [`docs/cli-and-api.md`](docs/cli-and-api.md) | Complete `protobay` CLI reference, `buf` workflows, Web UI routes, supported Buf ConnectRPC services, JSON/HTTP endpoints & architecture |
| [`examples/deploy/digitalocean/README.md`](examples/deploy/digitalocean/README.md) | Production single-VM deployment runbook with systemd, Caddy TLS/`h2c`, backups, and restore |
| [`config.example.yaml`](config.example.yaml) | Fully commented YAML configuration template with every key and built-in default |
| [`examples/deploy/docker-compose/README.md`](examples/deploy/docker-compose/README.md) | 60-second Docker Compose quickstart with PostgreSQL, MinIO, and Caddy |

## Limitations

- **No server-side generated SDKs or remote plugins:** `protobay` serves modules, dependency graphs, and compiled `FileDescriptorSet`s, but does not run remote codegen plugins or host language registries (npm, Maven, Go proxy). Run `buf generate` locally.
- **Synthesized legacy B4 digests:** Modern B5 (SHAKE256) digests match `buf` byte-for-byte. Legacy v1beta1 B4 digests are synthesized server-side and are self-consistent only within your `protobay` instance.
- **Fixed organization roles:** Organizations have three built-in roles (`viewer`, `member`, `owner`); there are no teams or custom RBAC policies.
- **Per-process throttling:** Failed-login lockouts (5 attempts / 15m) and `registry.write_rate_limit` are tracked in memory per process rather than shared across replicas; place an internet-facing deployment behind a rate-limiting proxy.
- **SQLite is single-host only:** Multi-replica deployments require PostgreSQL (`storage.metadata.backend: "postgres"`) and S3-compatible blob storage (`storage.blobs.backend: "s3"`).

## Development

Requires Go 1.26+ (and [`buf`](https://github.com/bufbuild/buf) for end-to-end tests):

```sh
go test ./...        # unit tests (or: make test-race)
make build           # builds bin/protobay
make e2e             # end-to-end suite driving the real buf CLI
```

See the [`Makefile`](Makefile) for PostgreSQL test targets (`make postgres-up`, `make test-postgres`, `make e2e-postgres`).

## License

Licensed under the [Apache-2.0](LICENSE) license.
