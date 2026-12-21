# Plugin specification

There are no installed plugins, provider integrations, or plugin runtime in
the current implementation. `src/plugin-registry.js` provides a tested
version-1 metadata validator and an in-memory catalog constructor only. The
default catalog is empty, the service exposes no plugin discovery endpoint,
and validated metadata does not make an integration available.

## Metadata manifest version 1

The local validator requires these fields and rejects unknown fields:

- `schemaVersion` (integer `1`), `id` and `provider` (lowercase identifiers),
  `version` (semantic version), and `category`.
- `authentication.strategy` plus `requiredProperties`.
- `configurationSchema`, restricted to a closed object schema whose fields
  have a primitive `string`, `number`, `integer`, or `boolean` type,
  description, and `secret` metadata flag. Both schema-required and
  authentication-required property names must refer to declared fields.
- Nonempty, unique `permissions`, `capabilities`, and `operations` lists.
- Explicit `supported` and `description` declarations for credential
  validation, health, and disconnect behavior.
- `errorMapping`, mapping upstream error identifiers only to the normalized
  error codes supported by this local validator.
- Nonempty `auditRequirements.events` and
  `auditRequirements.redactsCredentials: true`.

This is a repository-local metadata format, not a general JSON Schema
implementation or a published plugin contract. `secret` is declarative
redaction metadata; it is not secret storage or encryption. Manifests must not
contain credential values, executable paths, or code. Validation and catalog
lookup never load or invoke plugin code.

## Requirements before activation

Future plugins should use a versioned, validated manifest declaring a unique
identifier, provider, version, category, authentication strategy, configuration
schema, least-privilege permissions, capabilities, supported operations,
credential-validation behavior, health semantics, error mapping, disconnect
procedure, and audit requirements.

Keep the lifecycle explicit: discover, install, configure, authorize, validate,
activate, monitor, update, disable, revoke, uninstall. Activation must follow
successful real validation and must not imply that an external service is
configured. Do not execute untrusted plugin code in the API process; isolate
execution and credentials when a plugin runtime is designed.
