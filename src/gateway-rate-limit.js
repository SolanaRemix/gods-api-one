import { createHash } from 'node:crypto';

const WINDOW_SECONDS = 15 * 60;
const REQUEST_LIMIT = 120;
const EXPIRED_BUCKET_CLEANUP_BATCH = 100;

export async function checkGatewayRateLimit(pool, clientAddress) {
  const bucketHash = createHash('sha256')
    .update(`gateway:${clientAddress}`, 'utf8')
    .digest();
  const client = await pool.connect();
  let retryAfterSeconds = 0;

  try {
    await client.query('BEGIN');
    await client.query(
      `DELETE FROM gateway_invocation_rate_limits
       WHERE bucket_hash IN (
         SELECT bucket_hash FROM gateway_invocation_rate_limits
         WHERE expires_at <= now()
         ORDER BY expires_at
         LIMIT $1
       )`,
      [EXPIRED_BUCKET_CLEANUP_BATCH]
    );
    const { rows } = await client.query(
      `INSERT INTO gateway_invocation_rate_limits
         (bucket_hash, attempts, window_started_at, expires_at)
       VALUES ($1, 1, now(), now() + ($2 * interval '1 second'))
       ON CONFLICT (bucket_hash) DO UPDATE
       SET attempts = CASE
             WHEN gateway_invocation_rate_limits.expires_at <= now() THEN 1
             WHEN gateway_invocation_rate_limits.blocked_until IS NOT NULL
               THEN gateway_invocation_rate_limits.attempts
             ELSE gateway_invocation_rate_limits.attempts + 1
           END,
           window_started_at = CASE
             WHEN gateway_invocation_rate_limits.expires_at <= now() THEN now()
             ELSE gateway_invocation_rate_limits.window_started_at
           END,
           expires_at = CASE
             WHEN gateway_invocation_rate_limits.expires_at <= now()
               THEN now() + ($2 * interval '1 second')
             ELSE gateway_invocation_rate_limits.expires_at
           END,
           blocked_until = CASE
             WHEN gateway_invocation_rate_limits.expires_at <= now() THEN NULL
             WHEN gateway_invocation_rate_limits.blocked_until IS NOT NULL
               THEN gateway_invocation_rate_limits.blocked_until
             WHEN gateway_invocation_rate_limits.attempts >= $3
               THEN gateway_invocation_rate_limits.expires_at
             ELSE NULL
           END
       RETURNING CASE WHEN blocked_until IS NULL THEN 0
         ELSE GREATEST(1, ceil(extract(epoch FROM (blocked_until - now())))::integer)
       END AS "retryAfterSeconds"`,
      [bucketHash, WINDOW_SECONDS, REQUEST_LIMIT]
    );
    retryAfterSeconds = rows[0].retryAfterSeconds;
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }

  return retryAfterSeconds || null;
}
