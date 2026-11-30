BINARY      := bin/pbsr
DOCKER_IMAGE ?= pbsr
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# buf CLI version the e2e suite (test/e2e) is verified against.
BUF_VERSION := v1.75.0

.PHONY: build test test-race vet e2e install-buf clean docker-build

build:
	go build -trimpath -ldflags "-X main.version=$(VERSION)" -o $(BINARY) ./cmd/pbsr

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

# Runs the end-to-end suite against the real buf CLI ($$BUF_BIN or buf on PATH);
# it skips when buf is not installed.
e2e:
	go test -tags e2e -count=1 -v ./test/e2e/...

install-buf:
	go install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)

clean:
	rm -rf bin

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(DOCKER_IMAGE):$(VERSION) -t $(DOCKER_IMAGE):latest .
