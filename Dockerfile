# syntax=docker/dockerfile:1

# --- build stage ---
FROM golang:1.26-alpine AS build

WORKDIR /src

# Cache module downloads.
COPY go.mod go.sum ./
RUN go mod download

# Build the static binary. The registry uses pure-Go SQLite (modernc.org/sqlite),
# so CGO can be disabled.
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build \
      -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/protobay ./cmd/protobay

# --- runtime stage ---
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/protobay /protobay
COPY --from=build --chown=nonroot:nonroot /src/config.example.yaml /etc/protobay/config.yaml

# Writable data directory for the SQLite database and blob store. Owned by the
# nonroot user so a named volume inherits the correct ownership.
WORKDIR /data
ENV PROTOBAY_STORAGE_DATA_DIR=/data
VOLUME /data

EXPOSE 8080

ENTRYPOINT ["/protobay"]
CMD ["serve", "--config", "/etc/protobay/config.yaml"]
