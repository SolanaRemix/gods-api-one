# Architecture

## Current implementation

The repository contains a small Node.js HTTP service backed by PostgreSQL
through `pg`. `src/server.js` exposes process health, authentication, and
organization-scoped project routes. Authentication persists users and sessions
through `src/auth.js`; project operations use the RBAC-aware domain service in
`src/projects.js`. Database migrations are managed separately by
`src/migrations.js`.
`POST /v1/gateway/invoke` verifies the project API key and invocation scope,
then returns an explicit not-configured response; there is no provider request
forwarding or adapter implementation.

Registration creates a user, an owner organization, and an opaque session in a
single transaction. Passwords are hashed with Node.js `scrypt`; sessions are
random opaque values whose SHA-256 digests are stored in the database. The
project service checks organization membership for every read and role-based
project creation, and records creation audit events transactionally.

There is no frontend, email verification or recovery flow, credential vault,
provider router, background worker, rate limiter, or deployment definition.
No production framework or cloud platform has been selected or integrated.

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

Protected routes validate input, verify the opaque access token, authorize
organization/project scope server-side, invoke a domain service, persist
required audit events transactionally where possible, and return normalized
responses. Never trust a tenant identifier solely because it was supplied by
a client.
