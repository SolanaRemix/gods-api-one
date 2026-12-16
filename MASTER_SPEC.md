# GODS API ONE master specification

## Product intent

GODS API ONE is intended to become a multi-tenant API control plane. The initial
operating mode is bring-your-own-key (BYOK). Managed-provider access, billing,
and third-party integrations must remain disabled until their security,
authorization, commercial, and operational prerequisites are implemented and
verified.

The product requirements in the originating project directive are the product
roadmap. This file records implementation constraints; it is not evidence that
the roadmap has been delivered.

## Non-negotiable constraints

- Preserve the repository as the sole source of truth.
- Do not claim features, integrations, tests, deployment, or external
  verification without recorded evidence.
- Do not expose, log, or store provider secrets in plaintext.
- Enforce tenant authorization on every tenant-owned operation before adding
  tenant-owned resources.
- Use versioned migrations for future database changes.
- Keep provider-specific behavior behind independently testable adapters.
- Do not execute third-party plugin code in the API process.
- Make external authorization, credentials, and deployment prerequisites
  explicit blockers rather than fabricating success.

## Delivery order

Work in dependency order: repository baseline and service foundation; identity
and tenant authorization; database and migrations; credential and API-key
security; gateway and provider adapters; Google and plugin integrations;
billing and usage; developer experience; operational hardening and verified
deployment.

See [implementation status](IMPLEMENTATION_STATUS.md) and
[acceptance evidence](ACCEPTANCE_EVIDENCE.md) for what is actually present.
