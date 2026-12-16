# Security

## Current security boundary

The only route currently implemented is a read-only health endpoint. It returns
no credentials or tenant data. The service has no authentication, authorization,
database, or secrets integration; do not add tenant-owned or secret-bearing
operations until those controls are designed and tested.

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
