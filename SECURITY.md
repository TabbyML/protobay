# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅        |

Only the latest `0.1.x` release receives security fixes. There are no backports
to older releases; please upgrade to the latest patch before reporting.

## Reporting a vulnerability

Please **do not** report security vulnerabilities in public issues, pull requests,
or discussions.

Report them privately through GitHub Security Advisories:

1. Open the **Security** tab of this repository: <https://github.com/TabbyML/protobay/security>.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected version(s), and — if possible — a minimal reproduction.

We will acknowledge the report, investigate, and coordinate a fix and disclosure
with you. Please allow a reasonable window for a fix to be released before any
public disclosure.

## In scope

protobay is a self-hosted registry, so operators own their deployment, network,
and secrets. Security-relevant areas include:

- Authentication, session, and API-token handling: password/OAuth2/OIDC sign-in, the device flow, session and CSRF tokens, and token issuance/revocation.
- Server-side request forgery (SSRF) through `registry.upstreams` cross-registry fetches or push webhooks.
- Path traversal or unsafe handling in local filesystem blob storage and upload/archive processing.
- Cross-site scripting (XSS) and content-security-policy weaknesses in the embedded web UI.

## Out of scope

- Known vulnerabilities in third-party dependencies that are tracked upstream.
- Misconfiguration of a self-hosted deployment, such as exposed admin tokens, missing TLS, or weak secrets.
- Denial of service that is better mitigated at the network edge.
