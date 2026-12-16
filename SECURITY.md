# Security

## Current security boundary

The only HTTP route currently implemented is a read-only health endpoint. The
service has no HTTP authentication or authorization. A PostgreSQL migration
defines identity, organization, membership, project, hashed-session-token, and
audit-event storage, but the application does not yet read or write these
records. Do not add tenant-owned or secret-bearing HTTP operations until
authentication and server-side authorization are implemented and tested.

Session storage accepts only 32-byte token hashes; the database does not issue
tokens, hash passwords, authenticate users, or enforce application-level RBAC.
Those are responsibilities of future application services.

## Required controls before protected features

- Authenticate requests and enforce server-side organization/project RBAC.
- Keep virtual GODS API keys distinct from upstream credentials; store only
  appropriate one-way hashes for virtual keys and encrypted provider secrets.
- Use envelope encryption with an approved key-management service for
  production credentials; never log secrets or include them in errors.
- Validate inputs and bound request sizes, timeouts, and rates.
- Restrict outbound provider destinations to documented, trusted endpoints;
  prevent arbitrary URL forwarding and SSRF.
- Verify webhook signatures and process events idempotently.
- Audit privileged credential, access, and billing operations without logging
  secret values or sensitive request bodies.
- Review dependencies and configuration before deployment; use least privilege.

No production security audit has been performed. Do not treat this document as
an attestation.
