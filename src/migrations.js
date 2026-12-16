import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const DEFAULT_MIGRATIONS_DIRECTORY = fileURLToPath(
  new URL('../migrations/', import.meta.url)
);
const MIGRATION_FILENAME = /^\d{3}_[a-z0-9_]+\.sql$/;
const LOCK_NAMESPACE = 1935630414;

async function loadMigrations(directory) {
  const filenames = (await readdir(directory))
    .filter((filename) => MIGRATION_FILENAME.test(filename))
    .sort();

  return Promise.all(filenames.map(async (name) => {
    const sql = await readFile(resolve(directory, name), 'utf8');
    return {
      name,
      checksum: createHash('sha256').update(sql).digest('hex'),
      sql
    };
  }));
}

export async function migrate(pool, { directory = DEFAULT_MIGRATIONS_DIRECTORY, onApplied = () => {} } = {}) {
  const migrations = await loadMigrations(directory);
  const client = await pool.connect();
  let locked = false;

  try {
    await client.query('SELECT pg_advisory_lock($1, 1)', [LOCK_NAMESPACE]);
    locked = true;
    await client.query(`
      CREATE TABLE IF NOT EXISTS gods_api_schema_migrations (
        name text PRIMARY KEY,
        checksum char(64) NOT NULL,
        applied_at timestamptz NOT NULL DEFAULT now()
      )
    `);

    const { rows } = await client.query(
      'SELECT name, checksum FROM gods_api_schema_migrations ORDER BY name'
    );
    const applied = new Map(rows.map(({ name, checksum }) => [name, checksum]));
    const availableNames = new Set(migrations.map(({ name }) => name));

    for (const name of applied.keys()) {
      if (!availableNames.has(name)) {
        throw new Error(`Applied migration ${name} is missing from the migration directory`);
      }
    }

    for (const migration of migrations) {
      const existingChecksum = applied.get(migration.name);
      if (existingChecksum !== undefined) {
        if (existingChecksum !== migration.checksum) {
          throw new Error(`Applied migration ${migration.name} has changed`);
        }
        continue;
      }

      await client.query('BEGIN');
      try {
        await client.query(migration.sql);
        await client.query(
          'INSERT INTO gods_api_schema_migrations (name, checksum) VALUES ($1, $2)',
          [migration.name, migration.checksum]
        );
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      }
      onApplied(migration.name);
    }
  } finally {
    try {
      if (locked) {
        await client.query('SELECT pg_advisory_unlock($1, 1)', [LOCK_NAMESPACE]);
      }
    } finally {
      client.release();
    }
  }
}
