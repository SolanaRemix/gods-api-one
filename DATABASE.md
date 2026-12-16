# Database

PostgreSQL is the planned relational source of truth. The initial versioned
migration is `migrations/001_identity_tenant_core.sql`; it defines users,
organizations, organization memberships and roles, projects, environments,
hashed-token session storage, and audit events. Composite project/environment
keys prevent associating an environment with a project from another
organization. Database constraints enforce unique user email, organization
slug, membership, and session-token hashes.

Run migrations against an explicitly provisioned PostgreSQL database by
setting `DATABASE_URL` to its PostgreSQL connection URL and running:

```sh
npm run db:migrate
```

The runner serializes migration execution with a PostgreSQL advisory lock,
applies each migration transactionally, records SHA-256 checksums, and refuses
to continue if an already-applied migration changes or disappears. Treat
applied migration files as immutable; make schema changes in a new migration.
The runner does not create databases or provision credentials.

The migration has been tested against PostgreSQL 17 in a temporary local
container. Authentication and project services connect to PostgreSQL when
`DATABASE_URL` is configured. No production application database is configured
or deployed. User registration, session lifecycle, membership authorization,
and project operations are implemented; email account lifecycle, retention,
backup, and disaster recovery remain unimplemented.
