import { pathToFileURL } from 'node:url';
import { Pool } from 'pg';
import { migrate } from './migrations.js';

export async function runMigrations() {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString || !/^postgres(?:ql)?:\/\//i.test(connectionString)) {
    throw new Error('DATABASE_URL must contain a PostgreSQL connection URL');
  }

  const pool = new Pool({ connectionString, max: 1 });
  try {
    await migrate(pool, {
      onApplied: (name) => process.stdout.write(`Applied ${name}\n`)
    });
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runMigrations().catch(() => {
    process.stderr.write('Database migrations failed; verify database access and migration diagnostics.\n');
    process.exitCode = 1;
  });
}
