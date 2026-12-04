# Deploying protobay on a DigitalOcean Droplet

This runbook takes a fresh DigitalOcean Droplet to a working, `buf`-compatible registry at
`https://registry.example.com`, with systemd supervising the server, Caddy terminating TLS,
and scheduled backups. Replace `registry.example.com` throughout with your own hostname.

The registry runs as a plaintext h2c origin on `127.0.0.1:8080`; Caddy is the only public
listener and forwards prior-knowledge h2c to it. Metadata (SQLite) and blobs live under
`/var/lib/protobay`, and every secret lives in `/etc/protobay/protobay.env` — never in the
YAML config and never in git.

Example files shipped with the repository and referenced below:

| File | Purpose |
|---|---|
| [`examples/deploy/digitalocean/Caddyfile`](../examples/deploy/digitalocean/Caddyfile) | Caddy site: automatic TLS + h2c reverse proxy |
| [`examples/deploy/digitalocean/protobay.service`](../examples/deploy/digitalocean/protobay.service) | systemd unit for `protobay serve` |
| [`examples/deploy/digitalocean/backup.sh`](../examples/deploy/digitalocean/backup.sh) | SQLite `VACUUM INTO` + blob archive |

Looking for container or Kubernetes deployments instead?

- **Docker Compose stack (PostgreSQL + MinIO + Caddy):** [`examples/deploy/docker-compose/`](../examples/deploy/docker-compose/)
- **Kubernetes minimal Helm chart:** [`charts/protobay/`](../charts/protobay/)

## 0. Prerequisites

- A DigitalOcean account with an SSH key registered.
- Control of DNS for your domain (this guide uses `registry.example.com` as a placeholder).
- The [`buf`](https://github.com/bufbuild/buf) CLI on the machine you push from. The repo
  pins v1.75.0: `make install-buf`.
- The repository checked out locally (to copy the `examples/deploy/digitalocean/` files).

## 1. Create the Droplet

- **Image:** Ubuntu 24.04 LTS (x86-64).
- **Size:** Basic, **1 GB RAM / 1 vCPU / 25 GB SSD** (`s-1vcpu-1gb`). Enough for a small
  registry; choose 2 GB if you expect heavy concurrent `buf` traffic or very large modules.
- **Region:** closest to your users.
- **Authentication:** SSH key.
- Note the Droplet's public IPv4 address (and IPv6, if enabled).

Everything below is run on the Droplet as a user with `sudo`, unless a step says otherwise.

## 2. DNS

Point your registry hostname (`registry.example.com`) at the Droplet in your DNS provider
(for example, Cloudflare):

| Type | Name | Value | Proxy status |
|---|---|---|---|
| `A` | `registry` | Droplet public IPv4 | DNS only (grey cloud / proxy OFF) |
| `AAAA` | `registry` | Droplet public IPv6 (only if IPv6 is enabled) | DNS only (grey cloud / proxy OFF) |

If your DNS is managed in Cloudflare (or another reverse-proxy CDN), keep the proxy **off**
so Caddy can complete the ACME (Let's Encrypt HTTP-01) challenge for `registry.example.com`.
The alternative is to keep the Cloudflare proxy on with a Cloudflare Origin Certificate and
SSL mode **Full (strict)**.

Caddy's ACME issuance needs the name to resolve before it can get a certificate, so verify:

```sh
dig +short registry.example.com A
# -> <droplet-ipv4>
```

## 3. Firewall

Open only SSH, HTTP, and HTTPS. Preferred: attach a **DigitalOcean Cloud Firewall** to the
Droplet with these inbound rules:

| Protocol | Port | Sources |
|---|---|---|
| TCP | 22 | your IP (or `0.0.0.0/0` if you cannot pin it) |
| TCP | 80 | `0.0.0.0/0`, `::/0` — ACME HTTP-01 challenge and HTTP→HTTPS redirect |
| TCP | 443 | `0.0.0.0/0`, `::/0` — TLS |

Leave outbound at the default (all traffic allowed). Port 8080 stays closed: protobay binds
loopback only.

Optionally add host-level `ufw` as defense in depth:

```sh
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status
```

## 4. Base packages and service account

```sh
sudo apt-get update
sudo apt-get install -y ca-certificates curl git sqlite3 openssl

# Service account (no login shell) and directories.
sudo useradd --system --home /var/lib/protobay --shell /usr/sbin/nologin protobay
sudo install -d -o protobay -g protobay -m 0750 /var/lib/protobay
sudo install -d -o root -g protobay -m 0750 /etc/protobay
```

`/var/lib/protobay` is the persistent data path: it holds `protobay.db` and `blobs/`.

## 5. Install the protobay binary

### Option A — prebuilt release archive (fastest)

Download the latest `linux_amd64` (or `linux_arm64`) tarball from
[GitHub Releases](https://github.com/TabbyML/protobay/releases), verify the checksum, and
install the static binary:

```sh
# Replace vX.Y.Z with the release tag from GitHub Releases.
curl -fsSL -o /tmp/protobay.tar.gz \
  https://github.com/TabbyML/protobay/releases/download/vX.Y.Z/protobay_X.Y.Z_linux_amd64.tar.gz
tar -C /tmp -xzf /tmp/protobay.tar.gz protobay
sudo install -m 0755 /tmp/protobay /usr/local/bin/protobay
protobay version
```

### Option B — build from source

protobay is a single static Go binary (pure-Go SQLite, no cgo). On the Droplet:

```sh
# Install Go 1.26 or newer. Check https://go.dev/dl/ for the current tarball URL.
curl -fsSL -o /tmp/go.tar.gz https://go.dev/dl/go1.26.0.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf /tmp/go.tar.gz
export PATH="$PATH:/usr/local/go/bin"

git clone https://github.com/TabbyML/protobay.git
cd protobay
make build
sudo install -m 0755 bin/protobay /usr/local/bin/protobay
protobay version
```

### Option C — extract from the container image

If you would rather not install the Go toolchain, pull the published image (or build locally
with `make docker-build`) and copy the same static binary out of it:

```sh
docker create --name protobay-extract ghcr.io/tabbyml/protobay:latest
docker cp protobay-extract:/protobay /tmp/protobay
docker rm protobay-extract
sudo install -m 0755 /tmp/protobay /usr/local/bin/protobay
protobay version
```

All three options yield the identical binary the systemd unit runs from `/usr/local/bin/protobay`.

## 6. Configure the server

Write `/etc/protobay/protobay.yaml`. It contains no secrets — only paths and the public host:

```sh
sudo tee /etc/protobay/protobay.yaml >/dev/null <<'EOF'
server:
  # Loopback only: Caddy is the public listener.
  addr: "127.0.0.1:8080"
  # Must match the host buf dials; it is embedded in synthesized v1 buf.yaml/buf.lock.
  public_host: "registry.example.com"
  # No certs here: Caddy terminates TLS and forwards prior-knowledge h2c.
  h2c: true

storage:
  data_dir: /var/lib/protobay
  metadata:
    backend: "sqlite"
  blobs:
    backend: "fs"

auth:
  admin_username: "admin"
  allow_anonymous_read: true

webui:
  enabled: true
  title: "protobay"
EOF
sudo chown root:protobay /etc/protobay/protobay.yaml
sudo chmod 0640 /etc/protobay/protobay.yaml
```

The only settings that differ from the defaults are `addr` (loopback), `public_host`,
`data_dir`, and `h2c: true`. No new configuration keys are required.

## 7. Secrets: the env file

Secrets are read from `/etc/protobay/protobay.env`, which the systemd unit loads via
`EnvironmentFile`. Create it `chmod 600`, owned by root:

```sh
sudo install -m 0600 -o root -g root /dev/null /etc/protobay/protobay.env
sudo tee /etc/protobay/protobay.env >/dev/null <<EOF
PROTOBAY_ADMIN_TOKEN=$(openssl rand -hex 32)
PROTOBAY_WEBUI_SESSION_SECRET=$(openssl rand -hex 32)
EOF
sudo chmod 600 /etc/protobay/protobay.env
sudo ls -l /etc/protobay/protobay.env
# -rw------- 1 root root ... /etc/protobay/protobay.env
```

Notes:

- `PROTOBAY_ADMIN_TOKEN` is the bootstrap admin token. The server compares it in constant
  time and never stores it, and it ensures the `admin` user exists on startup, so any strong
  random value works.
- `PROTOBAY_WEBUI_SESSION_SECRET` must be at least 32 bytes so web UI sessions survive
  restarts.
- systemd `EnvironmentFile` syntax is `KEY=value`, one per line, no `export` and no quoting
  unless a value contains spaces.
- Add OIDC client secrets here too (`PROTOBAY_AUTH_OIDC_CLIENT_SECRET=...`) rather than in
  the YAML. (`auth.oauth2` providers have no env override and live in `/etc/protobay/protobay.yaml`,
  which is `chmod 0640 root:protobay`.)
- `.gitignore` already ignores `.env`. Never commit this file or its contents.

## 8. Install the systemd unit

```sh
# From the repository checkout:
sudo install -m 0644 examples/deploy/digitalocean/protobay.service /etc/systemd/system/protobay.service

# Apply database migrations, then start and enable the service.
sudo -u protobay /usr/local/bin/protobay migrate --config /etc/protobay/protobay.yaml
sudo systemctl daemon-reload
sudo systemctl enable --now protobay
systemctl status protobay --no-pager
```

The unit runs `protobay serve --config /etc/protobay/protobay.yaml` as the `protobay` user,
loads `/etc/protobay/protobay.env`, restarts on failure (`Restart=on-failure`), and starts
after `network-online.target`. Because `storage.data_dir` is `/var/lib/protobay`, the SQLite
database and blobs survive reboots and service restarts.

## 9. Install Caddy (TLS termination)

Install Caddy from the official apt repository:

```sh
sudo apt-get install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
  | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
  | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt-get update
sudo apt-get install -y caddy
```

Install the site config, replace `registry.example.com` with your hostname, and reload:

```sh
sudo install -m 0644 examples/deploy/digitalocean/Caddyfile /etc/caddy/Caddyfile
sudo sed -i 's/registry\.example\.com/your.registry.host/g' /etc/caddy/Caddyfile # edit if needed
sudo systemctl reload caddy
sudo journalctl -u caddy -n 30 --no-pager
```

Caddy requests a certificate for `registry.example.com` over ACME on first start (ports 80/443
must be reachable), redirects HTTP to HTTPS, and proxies to the h2c origin at
`127.0.0.1:8080`.

## 10. Verify the deployment

```sh
curl -fsS https://registry.example.com/healthz   # -> ok
curl -fsS https://registry.example.com/readyz    # -> ok
curl --http2 -sSI https://registry.example.com/ | head -n 1   # -> HTTP/2 200
```

`/readyz` checks the SQLite metadata store and the blob store. If it fails, inspect
`sudo journalctl -u protobay -n 50 --no-pager` and `sudo journalctl -u caddy -n 50 --no-pager`.

To enable Prometheus scraping locally without exposing `/metrics` through Caddy, set
`server.metrics_enabled: true` and `server.metrics_addr: "127.0.0.1:9090"` in
`/etc/protobay/protobay.yaml` and restart `protobay`.

## 11. Seed the `acme` modules and run a `buf push` smoke test

Create the `acme` user and mint a token on the Droplet:

```sh
sudo -u protobay /usr/local/bin/protobay user create acme --config /etc/protobay/protobay.yaml
sudo -u protobay /usr/local/bin/protobay token create --user acme --note seed \
  --config /etc/protobay/protobay.yaml
# prints protobay_... once; copy it
```

From your workstation, log in and push a first module. The module name is
`<public_host>/<owner>/<module>`, so it must start with `registry.example.com/acme/`:

```sh
export BSR_TOKEN='protobay_...'          # the token printed above
echo "$BSR_TOKEN" | buf registry login registry.example.com --token-stdin

mkdir -p ~/protobay-seed
cd ~/protobay-seed

cat > buf.yaml <<'EOF'
version: v2
modules:
  - path: .
    name: registry.example.com/acme/weather
EOF

mkdir -p acme/weather/v1
cat > acme/weather/v1/weather.proto <<'EOF'
syntax = "proto3";

package acme.weather.v1;

// Forecast is a single weather forecast.
message Forecast {
  string city = 1;
  int32 temperature_c = 2;
}
EOF

buf push --create --create-visibility public
```

Round-trip the module back from the registry:

```sh
buf build registry.example.com/acme/weather -o /tmp/weather.binpb
buf export registry.example.com/acme/weather:main -o /tmp/weather-export
```

A successful `buf push` followed by `buf build`/`buf export` proves the h2c origin, Caddy's
TLS termination, authentication, and digest verification all work end to end. You can also
log in with the browser device flow instead of `--token-stdin`:

```sh
sudo -u protobay /usr/local/bin/protobay user set-password acme \
  --password-stdin --config /etc/protobay/protobay.yaml
buf registry login registry.example.com
```

## 12. Backups

[`examples/deploy/digitalocean/backup.sh`](../examples/deploy/digitalocean/backup.sh) takes a consistent online SQLite snapshot with
`VACUUM INTO` and archives the blob directory; it is safe to run while the server is live.
Install it and run it once:

```sh
sudo install -m 0755 examples/deploy/digitalocean/backup.sh /usr/local/bin/protobay-backup
sudo /usr/local/bin/protobay-backup
sudo ls -R /var/backups/protobay
```

Each run writes `/var/backups/protobay/<UTC-stamp>/protobay.db` and `blobs.tar.gz`, then
prunes snapshots older than `PROTOBAY_BACKUP_KEEP_DAYS` (default 14). Overridable knobs:
`PROTOBAY_STORAGE_DATA_DIR`, `PROTOBAY_BACKUP_DIR`, `PROTOBAY_BACKUP_KEEP_DAYS`.

Schedule it with cron:

```
15 3 * * * /usr/local/bin/protobay-backup >> /var/log/protobay-backup.log 2>&1
```

or with a systemd timer — the exact unit text is in the header of
`examples/deploy/digitalocean/backup.sh`.

Blobs are immutable and content-addressed, so a blob archive taken after the database
snapshot is always consistent with it. Copy `/var/backups/protobay` off the Droplet
(another host, object storage, or `doctl compute ...`) for real durability.

## 13. Restore

Stop the server, replace the data directory from a snapshot, and start it again:

```sh
sudo systemctl stop protobay

# Pick a snapshot.
STAMP=20260101T031500Z
sudo -u protobay rm -f /var/lib/protobay/protobay.db \
  /var/lib/protobay/protobay.db-wal /var/lib/protobay/protobay.db-shm
sudo -u protobay install -m 0644 "/var/backups/protobay/${STAMP}/protobay.db" \
  /var/lib/protobay/protobay.db
sudo -u protobay rm -rf /var/lib/protobay/blobs
sudo -u protobay tar -C /var/lib/protobay -xzf "/var/backups/protobay/${STAMP}/blobs.tar.gz"

sudo systemctl start protobay
curl -fsS https://registry.example.com/readyz   # -> ok
```

Migrations run automatically on start, so restoring an older snapshot and starting the server
upgrades it in place.

## 14. Updating protobay

```sh
cd ~/protobay && git pull
make build
sudo install -m 0755 bin/protobay /usr/local/bin/protobay
sudo systemctl restart protobay
curl -fsS https://registry.example.com/readyz
```

Take a backup first (section 12). Migrations are applied automatically on start.

## 15. Troubleshooting

- **Caddy cannot get a certificate:** confirm `dig +short registry.example.com A` returns the
  Droplet IP and that ports 80/443 are open; check `sudo journalctl -u caddy -n 50`.
- **`readyz` returns 503:** the body names the failing check (metadata or blob store); check
  `sudo journalctl -u protobay -n 50`.
- **`buf push` fails digest verification:** `server.public_host` must be exactly
  `registry.example.com` (no scheme, no trailing slash) and match the name in `buf.yaml`.
- **`permission denied` on `/var/lib/protobay`:** the directory must be owned by the
  `protobay` user, and the unit's `ReadWritePaths` must include it.
- **Env file not applied:** systemd reads it on start; after editing run
  `sudo systemctl restart protobay`.
