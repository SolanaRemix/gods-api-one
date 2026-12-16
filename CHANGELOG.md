# Changelog

## Unreleased

- Implement registration, login, revocable hashed sessions, authenticated
  profile reads, and membership/role-protected project APIs with transactional
  audit events.
- Add a PostgreSQL identity/tenant schema and transactional, checksum-guarded
  migration runner, verified against temporary PostgreSQL 17.
- Initialize a dependency-free Node.js service with a tested process health
  endpoint.
- Add truthful baseline architecture, security, database, API, plugin,
  deployment, implementation-status, and acceptance-evidence documentation.
