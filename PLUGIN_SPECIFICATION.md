# Plugin specification

There are no plugins or plugin runtime in the current implementation.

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
