# Deployment

No deployment workflow, cloud project, service, custom domain, database, or
production secret configuration exists in this repository. `godsapi.one` and
`api.godsapi.one` have not been verified and must not be represented as live.

## Local service

Requirements: Node.js 22 or newer.

```sh
npm test
npm start
```

The service listens on `127.0.0.1:3000` by default. `PORT` may be set to an
integer from 0 through 65535 and `HOST` may override the bind address. Port 0
asks the operating system to select an available port.
`GET /v1/health` reports process liveness; `GET /v1/ready` additionally
requires PostgreSQL connection acquisition and a query to complete within two
seconds and can be used as a readiness probe.

The HTTP server does not terminate TLS. Non-loopback authentication and project
requests are rejected unless they arrive from an exact IP in
`TRUSTED_PROXY_ADDRESSES` with the forwarded protocol set to HTTPS. A
TLS-terminating proxy must overwrite the forwarded protocol header; do not list
untrusted or client-controlled peers. This HTTPS requirement also applies to
configured proxies on loopback; only direct loopback peers not configured as
proxies receive the development exception. `TRUSTED_PROXY_ADDRESSES` contains
comma-separated exact addresses, not CIDR ranges. For login throttling, the
proxy must also overwrite `X-Forwarded-For` with a single client IP; if it
sends a chain or invalid value, login returns `503 client_address_unavailable`
instead of grouping all clients under the proxy address.

Before deploying, add and verify an appropriate production platform, health
checks, TLS, least-privilege identity, secrets management, database/migrations,
monitoring, backups, and rollback procedures. Deployment must wait until the
required owner-controlled accounts, permissions, and billing are available.
