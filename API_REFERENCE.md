# API reference

Base path: `/v1`. No public production base URL has been configured or verified.

The repository includes a dependency-free Node.js client at
`sdk/node/client.js` for the endpoints documented here. Supply an explicit
`/v1` base URL; non-loopback URLs must use HTTPS. It is not a published package
or a separate API, and it reports `501 provider_not_configured` for gateway
invocation until a real provider adapter is available.

## Plugin metadata

There is no plugin HTTP endpoint, installation flow, credential validation
service, or activation flow. `src/plugin-registry.js` currently validates
version-1 metadata and creates an in-memory catalog for local callers only.
This does not configure or enable a provider; see
[`PLUGIN_SPECIFICATION.md`](PLUGIN_SPECIFICATION.md).

## Health and readiness

### `GET /v1/health`

Returns HTTP 200 with process liveness JSON and `Cache-Control: no-store`. It
does not report database, worker, or provider health. Other methods return 405.

### `GET /v1/ready`

Returns HTTP 200 with `{ "status": "ready" }` only when PostgreSQL responds to
a readiness query within two seconds. If the database is unconfigured or unavailable, returns
HTTP 503 with `{ "status": "not_ready", "error": "dependency_unavailable" }`
without exposing database diagnostics. Other methods return 405.

## Shared API request limit

Implemented authentication, project, environment, key, audit, and gateway data
routes share a PostgreSQL-backed limit of 600 requests per source address per
15-minute window. Health and readiness probes are exempt. Exceeding the limit
returns `429 rate_limited` and `Retry-After`; the bucket stores a SHA-256 digest
of the source address. Registration, login, and gateway invocation also have
their documented, stricter route-specific limits. Source addresses behind a
trusted proxy are accepted only from one validated forwarded address.

## Authentication

Authentication requires PostgreSQL. Without `DATABASE_URL`, auth and project
routes return `503 authentication_unavailable`. PostgreSQL connection failures,
server startup/shutdown states, and recognized database transport failures on
these routes return the same generic 503 response without diagnostics;
unrecognized internal failures return `500 internal_error`.

### `POST /v1/auth/register`

Accepts JSON containing `email`, `password`, and `organizationName`. Email is
trimmed and lowercased; passwords must be 12–1024 UTF-8 bytes; organization
names must be 1–160 characters. Creates the account, an owner organization,
and a 30-day opaque session transactionally. Returns HTTP 201 with a user,
one-time session token, and expiry timestamp. Store the token securely.
Email verification is not implemented, so `emailVerified` is false.
Registration allows 20 attempts per client address per 15 minutes. Excess
requests return `429 rate_limited` and `Retry-After`.

Possible errors: `400 invalid_request`, `409 email_already_registered`,
`413 request_too_large`, `415 unsupported_media_type`.

### `POST /v1/auth/login`

Accepts JSON containing `email` and `password`, normalizes email, and returns a
new session on success. Invalid credentials return `401 invalid_credentials`
without distinguishing unknown accounts.
Login attempts are limited to 5 per 15 minutes for a client-address/email pair
and 120 per 15 minutes per client address. A throttled request returns
`429 rate_limited` and a `Retry-After` header. Successful login resets the
pair-specific counter. Login through a trusted proxy without one validated
forwarded client address returns `503 client_address_unavailable`.

### `POST /v1/auth/change-password`

Requires an authenticated session and JSON containing `currentPassword`
and `newPassword` (both 12–1024 UTF-8 bytes). The current password must match.
The password is replaced with a fresh scrypt hash, all other active sessions
are revoked, and the calling session remains valid. Successful changes return
HTTP 204 and create an audit event for each organization membership.

### `GET /v1/auth/me`

Requires an `Authorization` header using the standard HTTP bearer-token scheme
with the issued 32-byte random URL-safe session token. Returns the
authenticated user and organization memberships. Invalid, expired, or revoked
sessions return `401 unauthorized`.

### `POST /v1/auth/logout`

Requires the same session authorization and revokes that session. Success
returns HTTP 204 and records an audit event.

### `GET /v1/auth/sessions`

Lists the authenticated user's active, unexpired sessions with each session's
ID, creation and expiry times, and a `current` flag. Session tokens and token
hashes are never returned.

### `DELETE /v1/auth/sessions/{sessionId}`

Revokes an active session belonging to the authenticated user and records an
audit event for each organization membership. A user may revoke the current
session; subsequent requests with that token will be unauthorized. Sessions
that are expired, already revoked, or owned by another user return
`404 not_found`.
Database connection failures return `503 authentication_unavailable`.

## Projects

All project routes require session authorization.

### `GET /v1/projects?organizationId=<uuid>`

Lists projects only when the authenticated user is a member of the requested
organization. Unauthorized organization access returns `404 not_found`.

### `POST /v1/projects`

Accepts JSON containing `organizationId` and `name`. `OWNER`, `ADMIN`, and
`DEVELOPER` memberships may create a project; `VIEWER` receives `403
forbidden`. Creation adds a `DEVELOPMENT` environment and a `project.create`
audit event in the same transaction. Returns the new project with HTTP 201.

### `DELETE /v1/projects/{projectId}`

Requires an organization `OWNER` or `ADMIN` membership. Deletes the project and
cascades its environments and project API keys. The `project.delete` audit event
is committed in the same transaction and retained after deletion. Non-members
and missing projects receive `404 not_found`; other organization members receive
`403 forbidden`. Success returns HTTP 204.

## Organization audit events

### `GET /v1/organizations/{organizationId}/audit-events`

Requires organization membership with the `OWNER` or `ADMIN` role. Returns
events in reverse chronological order, scoped to that organization. `limit`
defaults to 50 and may be from 1 to 100. The opaque `cursor` returned when
another page is available can be supplied to continue pagination. Invalid
pagination values return `400 invalid_request`; non-members receive 404 and
other member roles receive 403. Event timestamps are UTC strings with
microsecond precision.

## Project environments

### `GET /v1/projects/{projectId}/environments`

Lists the authenticated member's project environments.

### `POST /v1/projects/{projectId}/environments`

Accepts JSON `{ "environment": "STAGING" }` or
`{ "environment": "PRODUCTION" }`. Only `OWNER` and `ADMIN` members may add
environments. Each project starts with `DEVELOPMENT`; duplicate environments
return `409 environment_exists`. Successful additions are audited. Environments
cannot be removed while project API keys refer to them.

## Project API keys

These management routes require an authenticated user session and one of the
project membership roles `OWNER`, `ADMIN`, or `DEVELOPER`. Keys are separate
from user sessions and are scoped to one project and environment.

### `POST /v1/projects/{projectId}/api-keys`

Accepts JSON with a required `name` (1–100 characters), optional `environment`
(`DEVELOPMENT`, `STAGING`, or `PRODUCTION`, default `DEVELOPMENT`), and optional
`expiresAt` timestamp no more than one year in the future. Issuing a key
requires that environment to exist for the project. Returns HTTP 201 with the
key metadata and its `gods_` token exactly once. Store the token securely; only
its SHA-256 digest and a short display prefix are persisted. The supported
scope is `gateway:invoke`; omitting scopes grants only that scope.

### `GET /v1/projects/{projectId}/api-keys`

Returns key metadata, prefix, last-used timestamp, expiry, and revocation
status. It never returns the token or token hash.

### `DELETE /v1/projects/{projectId}/api-keys/{keyId}`

Revokes an active key and returns HTTP 204. Creation and revocation are
recorded as audit events. Repeated or out-of-project revocation returns 404.

`verifyProjectApiKey` validates an issued token against the stored hash,
rejects expired or revoked keys, returns its project, environment, and scopes,
and updates `last_used_at`.

## Gateway invocation boundary

### `POST /v1/gateway/invoke`

Send a project API key using the standard `Authorization: Bearer` header. It
must have the `gateway:invoke` scope, and the request body must be a JSON object.
Requests are limited to 120 per client address per 15 minutes; the client
address is taken from a single validated `X-Forwarded-For` value only when the
direct peer is a configured trusted proxy. Exceeding the limit returns
`429 rate_limited` and a `Retry-After` header. Hashed rate-limit buckets are
shared across service instances and expire after the window.
Invalid, expired, or revoked keys receive `401 invalid_api_key`; keys without
the required scope receive `403 insufficient_scope`. A valid request currently
returns `501 provider_not_configured`. This endpoint verifies authorization
only: it does not forward the request, invoke a provider, or claim successful
execution. Requests exceeding the JSON body limit receive `413
request_too_large`; invalid JSON or content type receives the corresponding
request validation error. An unconfigured database returns `503
gateway_unavailable`; the route requires HTTPS outside loopback and accepts
only `POST`.

Request bodies are limited to 16 KiB. Unimplemented paths return 404.
Unsupported methods return 405 with an `Allow` header. Errors do not expose
database details.
