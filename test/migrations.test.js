import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { Pool } from 'pg';
import { migrate } from '../src/migrations.js';

const databaseUrl = process.env.TEST_DATABASE_URL;

describe('identity and tenant database migrations', { skip: !databaseUrl }, () => {
  let pool;

  before(async () => {
    pool = new Pool({ connectionString: databaseUrl, max: 2 });
    await migrate(pool);
  });

  after(async () => {
    await pool?.end();
  });

  it('applies migrations idempotently and records checksums', async () => {
    await migrate(pool);
    const { rows } = await pool.query(
      'SELECT name, checksum FROM gods_api_schema_migrations ORDER BY name'
    );

    assert.deepEqual(rows.map(({ name }) => name), ['001_identity_tenant_core.sql']);
    assert.match(rows[0].checksum, /^[a-f0-9]{64}$/);
  });

  it('enforces unique user identities and known membership roles', async () => {
    const userId = crypto.randomUUID();
    const organizationId = crypto.randomUUID();

    await pool.query('INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)', [
      userId, `${userId}@example.test`, 'test-only-password-hash'
    ]);
    await pool.query('INSERT INTO organizations (id, name, slug) VALUES ($1, $2, $3)', [
      organizationId, 'Test organization', `org-${userId}`
    ]);
    await pool.query(
      'INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, $3)',
      [organizationId, userId, 'OWNER']
    );

    await assert.rejects(
      pool.query(
        'INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, $3)',
        [organizationId, userId, 'UNKNOWN']
      ),
      { code: '22P02' }
    );
    await assert.rejects(
      pool.query(
        'INSERT INTO users (email, password_hash) VALUES ($1, $2)',
        [`${userId}@example.test`, 'test-only-password-hash']
      ),
      { code: '23505' }
    );
  });

  it('prevents assigning a project environment to another organization', async () => {
    const userId = crypto.randomUUID();
    const firstOrganizationId = crypto.randomUUID();
    const secondOrganizationId = crypto.randomUUID();
    const projectId = crypto.randomUUID();

    await pool.query('INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)', [
      userId, `${userId}@example.test`, 'test-only-password-hash'
    ]);
    for (const [id, slug] of [
      [firstOrganizationId, `org-${userId}`],
      [secondOrganizationId, `other-${userId}`]
    ]) {
      await pool.query('INSERT INTO organizations (id, name, slug) VALUES ($1, $2, $3)', [
        id, 'Test organization', slug
      ]);
    }
    await pool.query(
      'INSERT INTO projects (id, organization_id, name) VALUES ($1, $2, $3)',
      [projectId, firstOrganizationId, 'Tenant project']
    );

    await assert.rejects(
      pool.query(
        'INSERT INTO project_environments (project_id, organization_id, environment) VALUES ($1, $2, $3)',
        [projectId, secondOrganizationId, 'DEVELOPMENT']
      ),
      { code: '23503' }
    );
  });

  it('requires stored session tokens to be hashed with SHA-256 length', async () => {
    const userId = crypto.randomUUID();

    await pool.query('INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)', [
      userId, `${userId}@example.test`, 'test-only-password-hash'
    ]);

    await assert.rejects(
      pool.query(
        'INSERT INTO auth_sessions (user_id, token_hash, expires_at) VALUES ($1, $2, now() + interval \'1 hour\')',
        [userId, Buffer.from('plaintext-token')]
      ),
      { code: '23514' }
    );
    await pool.query(
      'INSERT INTO auth_sessions (user_id, token_hash, expires_at) VALUES ($1, $2, now() + interval \'1 hour\')',
      [userId, Buffer.alloc(32, 1)]
    );
  });
});
