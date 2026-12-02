BINARY      := bin/protobay
DOCKER_IMAGE ?= protobay
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# buf CLI version the e2e suite (test/e2e) is verified against.
BUF_VERSION := v1.75.0

# Local PostgreSQL started by `make postgres-up` (docker) for the Postgres tests.
POSTGRES_CONTAINER ?= protobay-postgres
POSTGRES_PORT      ?= 5432
PROTOBAY_TEST_POSTGRES_DSN ?= postgres://protobay:protobay@127.0.0.1:$(POSTGRES_PORT)/protobay?sslmode=disable

.PHONY: build test test-race test-postgres vet e2e e2e-postgres install-buf clean docker-build \
	postgres-up postgres-down

build:
	go build -trimpath -ldflags "-X main.version=$(VERSION)" -o $(BINARY) ./cmd/protobay

test:
	go test ./...

test-race:
	go test -race ./...

# Runs the PostgreSQL MetadataStore contract suite and the e2e Postgres variant
# against $(PROTOBAY_TEST_POSTGRES_DSN); each test uses a fresh schema.
test-postgres:
	PROTOBAY_TEST_POSTGRES_DSN='$(PROTOBAY_TEST_POSTGRES_DSN)' go test -count=1 ./internal/storage/postgres/...

vet:
	go vet ./...
	go vet -tags e2e ./test/e2e/...

# Runs the end-to-end suite against the real buf CLI ($$BUF_BIN or buf on PATH);
# it skips when buf is not installed. The Postgres variant skips unless
# PROTOBAY_TEST_POSTGRES_DSN is set (see e2e-postgres).
e2e:
	go test -tags e2e -count=1 -v ./test/e2e/...

e2e-postgres:
	PROTOBAY_TEST_POSTGRES_DSN='$(PROTOBAY_TEST_POSTGRES_DSN)' go test -tags e2e -count=1 -v -run TestPostgresMetadataBackend ./test/e2e/...

install-buf:
	go install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)

clean:
	rm -rf bin

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(DOCKER_IMAGE):$(VERSION) -t $(DOCKER_IMAGE):latest .

postgres-up:
	docker run -d --rm --name $(POSTGRES_CONTAINER) \
		-e POSTGRES_USER=protobay -e POSTGRES_PASSWORD=protobay -e POSTGRES_DB=protobay \
		-p 127.0.0.1:$(POSTGRES_PORT):5432 postgres:17
	@until docker exec $(POSTGRES_CONTAINER) pg_isready -U protobay -d protobay -h 127.0.0.1 >/dev/null 2>&1; do sleep 1; done
	@echo "export PROTOBAY_TEST_POSTGRES_DSN='$(PROTOBAY_TEST_POSTGRES_DSN)'"

postgres-down:
	docker rm -f $(POSTGRES_CONTAINER)
