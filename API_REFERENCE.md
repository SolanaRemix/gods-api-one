# API reference

Base path: `/v1`. No public production base URL has been configured or verified.

## Health

### `GET /v1/health`

Returns HTTP 200 with process liveness JSON and `Cache-Control: no-store`. It
does not report database, worker, or provider health. Other methods return 405.

## Authentication

Authentication requires PostgreSQL. Without `DATABASE_URL`, auth and project
routes return `503 authentication_unavailable`.

### `POST /v1/auth/register`

Accepts JSON containing `email`, `password`, and `organizationName`. Email is
trimmed and lowercased; passwords must be 12–1024 UTF-8 bytes; organization
names must be 1–160 characters. Creates the account, an owner organization,
and a 30-day opaque session transactionally. Returns HTTP 201 with a user,
one-time session token, and expiry timestamp. Store the token securely.
Email verification is not implemented, so `emailVerified` is false.

Possible errors: `400 invalid_request`, `409 email_already_registered`,
`413 request_too_large`, `415 unsupported_media_type`.

### `POST /v1/auth/login`

Accepts JSON containing `email` and `password`, normalizes email, and returns a
new session on success. Invalid credentials return `401 invalid_credentials`
without distinguishing unknown accounts.

### `GET /v1/auth/me`

Requires an `Authorization` header using the standard HTTP bearer-token scheme
with the issued 32-byte random URL-safe session token. Returns the
authenticated user and organization memberships. Invalid, expired, or revoked
sessions return `401 unauthorized`.

### `POST /v1/auth/logout`

Requires the same session authorization and revokes that session. Success
returns HTTP 204.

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

Request bodies are limited to 16 KiB. Unimplemented paths return 404.
Unsupported methods return 405 with an `Allow` header. Errors do not expose
database details.
