# Repository instructions

- Inspect the current implementation before changing architecture or choosing
  new dependencies.
- Keep implementation and documentation evidence-based. Distinguish planned,
  implemented, tested, and externally verified functionality; never imply that
  an integration or deployment succeeded without evidence.
- Run `npm test` and `npm run check` after changing the Node.js service.
- Do not introduce provider credentials, plaintext secrets, fake provider
  integrations, or unauthenticated tenant-owned operations.
- Use versioned migrations for future database changes and preserve existing
  lockfiles when dependencies are introduced.
- Update `IMPLEMENTATION_STATUS.md` and `ACCEPTANCE_EVIDENCE.md` when feature
  status or verification evidence changes.
