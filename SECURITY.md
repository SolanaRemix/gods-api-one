# Security

## Implemented controls

- Passwords use salted Node.js `scrypt` hashes; plaintext passwords are never
  stored or returned.
- Sessions use 32-byte cryptographically random tokens. Only SHA-256 token
  digests are stored; sessions expire after 30 days and can be individually
  revoked.
- Login failures do not distinguish unknown accounts from incorrect
  passwords. Request JSON is limited to 16 KiB, and error responses do not
  include database diagnostics.
- Project reads require organization membership. Project creation requires the
  `OWNER`, `ADMIN`, or `DEVELOPER` role. Membership checks happen server-side;
  cross-tenant access is not authorized by caller-supplied IDs alone.
- Project creation and its audit event are committed in the same transaction.
- Project API keys are generated with cryptographic randomness, shown only at
  issuance, and stored as SHA-256 hashes. Listing exposes only a short prefix.
  Keys are restricted to a project/environment and a constrained permission
  scope, support expiry and revocation, update last-used time on validation,
  and create audit events on issuance and revocation.
- Authentication and project routes return unavailable when no PostgreSQL
  connection is configured; they do not simulate success.
- The server binds to loopback by default. Authentication and project routes
  reject non-loopback plaintext requests; forwarded HTTPS is accepted only from
  exact peer addresses in `TRUSTED_PROXY_ADDRESSES`.

## Limitations before production

Email verification, password recovery, account lockout, authentication and API
rate limiting, trusted ingress configuration, and production database
operations have not been implemented or verified. The HTTP server does not
terminate TLS. Do not expose the service publicly until HTTPS termination,
proxy trust, and appropriate rate limiting are configured. The service has not
received a production security audit.

Encrypted provider credential vault, API-key authentication middleware for a
gateway, provider integrations, and webhook verification are not implemented.
Future secret-bearing operations must use envelope encryption and must not log
secrets or include them in errors.

This document is not a security attestation.
