# GODS API ONE

GODS API ONE is being developed as a universal API control plane. The
repository currently contains a Node.js HTTP service with a health endpoint,
PostgreSQL-backed authentication and sessions, and organization-scoped project
operations. Provider integrations, credential storage, billing, and the
dashboard are not implemented.

## Requirements

- Node.js 22 or newer

## Run locally

```sh
npm test
npm start
```

The API binds to `127.0.0.1:3000` by default. Check
`GET /v1/health` for process liveness. `PORT` and `HOST` can be set to override
the default bind configuration. The health endpoint does not imply that
external dependencies are available.

To apply the versioned PostgreSQL schema migration, set `DATABASE_URL` to a
provisioned PostgreSQL connection URL and run `npm run db:migrate`. See
`DATABASE.md` for migration behavior. Set `DATABASE_URL` before starting the
service to enable authentication and project routes; without it those routes
return `503`.
Non-loopback auth and project requests require TLS. When using a TLS-terminating
proxy, set `TRUSTED_PROXY_ADDRESSES` to its exact peer IP address(es); do not
trust forwarded protocol headers from arbitrary clients.

The HTTP and schema integration tests require `TEST_DATABASE_URL` to point to
a disposable PostgreSQL database before running `npm test`. Without that
variable, database-backed suites are skipped; the remaining process-level tests
still run.

See [implementation status](IMPLEMENTATION_STATUS.md) for current scope and
[acceptance evidence](ACCEPTANCE_EVIDENCE.md) for test evidence.

## Repository-local Node.js client

A dependency-free client for the currently implemented `/v1` routes is
available at `sdk/node/client.js`. It requires an explicit API base URL,
accepts HTTPS except for loopback development, and keeps the session token in
memory only. The module is not published as an npm package. Provider
invocation remains unavailable and is surfaced as the API's
`provider_not_configured` error.

```js
import { GodsApiClient } from './sdk/node/client.js';

const client = new GodsApiClient({
  baseUrl: 'http://127.0.0.1:3000/v1'
});
await client.login({ email, password });
const { user } = await client.me();
```

`GodsApiError` exposes the HTTP status, normalized error code, and
`Retry-After` seconds when provided.
