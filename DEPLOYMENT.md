# Deployment

No deployment workflow, cloud project, service, custom domain, database, or
production secret configuration exists in this repository. `godsapi.one` and
`api.godsapi.one` have not been verified and must not be represented as live.

## Local service

Requirements: Node.js 22 or newer.

```sh
npm test
npm start
```

The service listens on `0.0.0.0:3000` by default. `PORT` may be set to an
integer from 0 through 65535 and `HOST` may override the bind address. Port 0
asks the operating system to select an available port.

Before deploying, add and verify an appropriate production platform, health
checks, TLS, least-privilege identity, secrets management, database/migrations,
monitoring, backups, and rollback procedures. Deployment must wait until the
required owner-controlled accounts, permissions, and billing are available.
