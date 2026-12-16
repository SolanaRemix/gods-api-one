# Architecture

## Current implementation

The repository currently contains a small, dependency-free Node.js HTTP
service. `src/server.js` exposes only `GET /v1/health`; unknown paths return
404 and unsupported methods on that route return 405. The endpoint reports
that the HTTP process is responding. It does not check a database, provider,
worker, or other dependency.

There is no frontend, authentication, persistence, provider router, credential
vault, background worker, or deployment definition yet. No production framework
or cloud platform has been selected or integrated.

## Target shape

Retain a modular monolith until independent scaling or reliability needs
justify a separate worker. Keep transport, authentication/authorization,
domain services, persistence, and provider adapters behind explicit module
interfaces. A provider adapter must own provider-specific request and error
translation; API routes should orchestrate contracts rather than embed
provider behavior.

The target architecture in the project directive is a recommendation, not a
record of deployed infrastructure. Choose frameworks and managed services only
when a concrete feature and its operational requirements are being implemented.

## Request boundaries

For future protected routes, the intended sequence is: validate input, verify
authentication, authorize organization/project scope server-side, invoke a
domain service, persist required audit/usage events transactionally where
possible, and return normalized responses. Never trust a tenant identifier
solely because it was supplied by a client.
