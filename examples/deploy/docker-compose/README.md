# protobay Docker Compose Stack

A turnkey Docker Compose deployment running the full stateless architecture:

- **`protobay`** — BSR server speaking plaintext `h2c` on port `8080`
- **`postgres`** (`postgres:16-alpine`) — PostgreSQL metadata store
- **`minio`** (`minio/minio`) — S3-compatible content-addressed blob store (with a one-shot `minio-init` job that creates the bucket automatically)
- **`caddy`** (`caddy:2-alpine`) — TLS-terminating `h2c` reverse proxy on ports `80`/`443`

All state is stored in named Docker volumes (`postgres-data`, `minio-data`, `caddy-data`, `caddy-config`).

## 60-Second Quickstart

### 1. Configure environment variables

```sh
cd examples/deploy/docker-compose
cp .env.example .env
```

Generate secrets for `.env` (recommended before starting):

```sh
echo "PROTOBAY_ADMIN_TOKEN=$(openssl rand -hex 32)"
echo "PROTOBAY_WEBUI_SESSION_SECRET=$(openssl rand -hex 32)"
```

Paste those values into `.env`. For a public domain, also set:

```dotenv
PROTOBAY_PUBLIC_HOST=registry.example.com
CADDY_SITE_ADDRESS=registry.example.com
```

### 2. Start the stack

```sh
docker compose up -d
```

To build `protobay` from your local checkout instead of pulling a prebuilt image:

```sh
docker compose up -d --build
```

Verify both liveness and readiness (PostgreSQL + MinIO bucket):

```sh
curl -kfsS https://localhost/healthz   # -> ok
curl -kfsS https://localhost/readyz    # -> ok
```

Open <https://localhost/> in your browser to view the Web UI.

### 3. Bootstrap an admin user and API token

If you set `PROTOBAY_ADMIN_TOKEN` in `.env`, the `admin` user is created automatically on startup and that token works immediately.

You can also create users and mint scoped/personal API tokens directly via the `protobay` container (migrations run automatically on startup):

```sh
docker compose run --rm protobay user create admin --admin --config /etc/protobay/config.yaml
docker compose run --rm protobay token create --user admin --note dev --config /etc/protobay/config.yaml
# Optional: restrict a token to read-only or a single owner namespace:
# docker compose run --rm protobay token create --user admin --note ci --scope read --owner admin --config /etc/protobay/config.yaml
# prints protobay_... once; copy it
```

### 4. Push a module with `buf`

For local `localhost` testing, export Caddy's internal root CA so `buf` trusts the local TLS certificate (skip this step when using a real domain with Let's Encrypt):

```sh
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-local-ca.crt
export SSL_CERT_FILE="$PWD/caddy-local-ca.crt"
```

Log in and push a test module:

```sh
export BSR_TOKEN='protobay_...'   # token from step 3 (or PROTOBAY_ADMIN_TOKEN)
echo "$BSR_TOKEN" | buf registry login localhost --token-stdin

mkdir -p /tmp/protobay-smoke/admin/weather/v1
cd /tmp/protobay-smoke

cat > buf.yaml <<'EOF'
version: v2
modules:
  - path: .
    name: localhost/admin/weather
EOF

cat > admin/weather/v1/weather.proto <<'EOF'
syntax = "proto3";

package admin.weather.v1;

message Forecast {
  string city = 1;
  int32 temperature_c = 2;
}
EOF

buf push --create --create-visibility public
buf export localhost/admin/weather:main --output /tmp/protobay-smoke-export
```

Replace `localhost` with `registry.example.com` when targeting a production domain.

## Production Hardening

- Replace `POSTGRES_PASSWORD` and `MINIO_ROOT_PASSWORD` in `.env` with strong random values.
- Set `PROTOBAY_ADMIN_TOKEN` and `PROTOBAY_WEBUI_SESSION_SECRET` (at least 32 bytes) in `.env`.
- Pin `PROTOBAY_IMAGE` to an explicit release tag (for example `ghcr.io/tabbyml/protobay:v0.1.0`).
- Optionally enable Prometheus `/metrics` by setting `server.metrics_enabled: true` (and `server.metrics_addr` for an internal scrape port) in `protobay.yaml`, or via `PROTOBAY_SERVER_METRICS_ENABLED=true`.
- Point DNS for `registry.example.com` at the host and keep ports `80` and `443` open so Caddy can issue and renew Let's Encrypt certificates automatically.
- Back up PostgreSQL with `pg_dump` and replicate or snapshot the MinIO data volume.

## Tear Down

```sh
docker compose down          # stop containers, keep volumes
docker compose down -v       # stop containers and delete all volumes
```
