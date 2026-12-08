# Contributing to protobay

Thanks for your interest in improving protobay. This guide covers the basics for
building, testing, and submitting changes.

## Prerequisites

- [Go 1.26+](https://go.dev/dl/) — the toolchain version declared in `go.mod`.
- [`buf`](https://github.com/bufbuild/buf) (optional) — required for the end-to-end suite (`make e2e`). `make install-buf` installs the pinned version.
- [Docker](https://docs.docker.com/get-docker/) (optional) — for the PostgreSQL test targets (`make postgres-up`) and for building the container image.

## Build

```sh
make build                 # builds bin/protobay (trimpath, version-stamped)
# or:
go build ./cmd/protobay    # builds ./protobay
```

## Test

```sh
go test ./...              # unit tests
go test -race ./...        # unit tests with the race detector (make test-race)
```

The end-to-end suite drives the real `buf` CLI and skips when it is not installed:

```sh
make e2e                   # requires buf (install with: make install-buf)
```

PostgreSQL-backed tests use a Docker Postgres; see the [`Makefile`](Makefile):

```sh
make postgres-up           # starts Postgres and prints PROTOBAY_TEST_POSTGRES_DSN
make test-postgres         # metadata store contract suite
make e2e-postgres          # end-to-end suite against PostgreSQL
```

## Run locally

```sh
go build ./cmd/protobay
PROTOBAY_ADMIN_TOKEN=dev-admin-secret ./protobay serve
```

With no `--config`, the server uses built-in defaults: it listens on `:8080` and
stores data under `./data`. Open <http://localhost:8080/> for the web UI. See
[`config.example.yaml`](config.example.yaml) and
[`docs/configuration.md`](docs/configuration.md) for configuration.

## Formatting

Format Go code with `gofmt` before submitting:

```sh
gofmt -l .                 # list files that need formatting
gofmt -w .                 # apply formatting
```

## Pull requests

- Keep changes focused: one logical change per pull request.
- Add or update tests for behavior changes.
- Avoid adding new third-party dependencies where an existing dependency or the standard library will do.
- Run `gofmt`, `go vet ./...`, and `go test ./...` before opening the pull request.
