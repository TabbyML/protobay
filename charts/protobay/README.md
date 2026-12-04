# protobay Helm Chart

Minimal Kubernetes Helm chart for running stateless [`protobay`](https://github.com/TabbyML/protobay) replicas backed by PostgreSQL and an S3-compatible blob store.

## Prerequisites

- Kubernetes 1.24+
- Helm 3.10+
- An existing PostgreSQL database (migrations run automatically on startup)
- An existing S3-compatible bucket (AWS S3, Cloudflare R2, MinIO, etc.)

## Quickstart

### 1. Create a Kubernetes Secret (recommended)

Keep credentials out of Helm values by creating a Secret beforehand (or via External Secrets / Sealed Secrets):

```sh
kubectl create secret generic protobay-secrets \
  --from-literal=postgres-dsn='postgres://protobay:CHANGE_ME@postgres.default.svc:5432/protobay?sslmode=require' \
  --from-literal=s3-access-key-id='CHANGE_ME' \
  --from-literal=s3-secret-access-key='CHANGE_ME' \
  --from-literal=admin-token="$(openssl rand -hex 32)" \
  --from-literal=webui-session-secret="$(openssl rand -hex 32)"
```

> If you use AWS IAM Roles for Service Accounts (IRSA) or GCP/Azure Workload Identity, omit `s3-access-key-id` and `s3-secret-access-key` and set `serviceAccount.automount: true` along with the provider's ServiceAccount annotation.

### 2. Install the chart

```sh
helm upgrade --install protobay ./charts/protobay \
  --set config.server.publicHost=registry.example.com \
  --set config.storage.blobs.s3.bucket=protobay-blobs \
  --set config.storage.blobs.s3.region=us-east-1 \
  --set secrets.existingSecret=protobay-secrets \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=registry.example.com \
  --set ingress.hosts[0].paths[0].path=/ \
  --set ingress.hosts[0].paths[0].pathType=Prefix
```

Alternatively, for non-production clusters where you want the chart to create the `Secret`, leave `secrets.existingSecret` empty and pass `secrets.postgresDsn`, `secrets.adminToken`, and `secrets.webuiSessionSecret` via `--set` or a private values file.

## Key Values

| Value | Default | Description |
|---|---|---|
| `replicaCount` | `1` | Pod replicas (multi-replica requires PostgreSQL + S3 + shared `webuiSessionSecret`). |
| `image.repository` | `ghcr.io/tabbyml/protobay` | Container image repository. |
| `image.tag` | `""` (`appVersion`) | Container image tag. |
| `podSecurityContext.runAsNonRoot` | `true` | Runs pods as non-root UID/GID `65532` (distroless `nonroot`). |
| `securityContext.readOnlyRootFilesystem` | `true` | Enforces read-only root filesystem and drops all Linux capabilities. |
| `probes.liveness.path` | `/healthz` | Liveness probe HTTP endpoint. |
| `probes.readiness.path` | `/readyz` | Readiness probe HTTP endpoint (verifies PostgreSQL and S3 bucket). |
| `metrics.annotations.enabled` | `false` | Adds optional `prometheus.io/{scrape,path,port}` pod annotations (default path `/metrics`). Pair with `PROTOBAY_SERVER_METRICS_ENABLED=true` in `extraEnv` to turn on `/metrics`. |
| `service.appProtocol` | `kubernetes.io/h2c` | Advertises cleartext HTTP/2 (`h2c`) to Ingress controllers and gateways. |
| `config.server.publicHost` | `registry.example.com` | Public hostname dialed by `buf` clients. |
| `config.storage.metadata.backend` | `postgres` | Metadata store backend (`postgres` or `sqlite`). |
| `config.storage.blobs.backend` | `s3` | Blob store backend (`s3` or `fs`). |
| `config.storage.blobs.s3.*` | — | S3 bucket, region, optional custom endpoint, path-style toggle, and prefix. |
| `secrets.existingSecret` | `""` | Existing Secret holding `postgres-dsn`, optional S3 keys, `admin-token`, and `webui-session-secret`. |
| `ingress.enabled` | `false` | Creates a `networking.k8s.io/v1` Ingress (see `values.yaml` for Traefik / ingress-nginx `h2c` annotations). |
| `extraEnv` / `extraEnvFrom` | `[]` | Additional environment variables or ConfigMap/Secret `envFrom` entries (e.g., `PROTOBAY_SERVER_METRICS_ENABLED`, OIDC, rate limits, quotas, webhooks). |

## Multi-Replica Notes

- Set `secrets.webuiSessionSecret` (at least 32 bytes) to the same value across all replicas so browser sign-in cookies remain valid across pods.
- Keep `config.storage.gcInterval: "0s"` when running multiple replicas and schedule `protobay blob gc --yes` from a single Kubernetes `CronJob`.
