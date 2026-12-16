import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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

    assert.deepEqual(rows.map(({ name }) => name), [
      '001_identity_tenant_core.sql',
      '002_project_api_keys.sql',
      '003_api_key_scopes.sql',
      '004_api_key_environment_fk.sql'
    ]);
    assert.match(rows[0].checksum, /^[a-f0-9]{64}$/);
  });

  it('refuses to rerun an edited migration after it was applied', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'gods-api-migrations-'));
    const migrationName = '001_identity_tenant_core.sql';

    try {
      const source = new URL(`../migrations/${migrationName}`, import.meta.url);
      await copyFile(source, join(directory, migrationName));
      await copyFile(
        new URL('../migrations/002_project_api_keys.sql', import.meta.url),
        join(directory, '002_project_api_keys.sql')
      );
      await copyFile(
        new URL('../migrations/003_api_key_scopes.sql', import.meta.url),
        join(directory, '003_api_key_scopes.sql')
      );
      await copyFile(
        new URL('../migrations/004_api_key_environment_fk.sql', import.meta.url),
        join(directory, '004_api_key_environment_fk.sql')
      );
      const changedSql = await readFile(join(directory, migrationName), 'utf8');
      await writeFile(join(directory, migrationName), `${changedSql}\n-- changed\n`);

      await assert.rejects(
        migrate(pool, { directory }),
        new RegExp(`Applied migration ${migrationName} has changed`)
      );
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('enforces unique user identities and known membership roles', async () => {
    const userId = randomUUID();
    const organizationId = randomUUID();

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
    const userId = randomUUID();
    const firstOrganizationId = randomUUID();
    const secondOrganizationId = randomUUID();
    const projectId = randomUUID();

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
    const userId = randomUUID();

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
      [userId, randomBytes(32)]
    );
  });
});
