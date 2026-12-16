import { createHash } from 'node:crypto';

const WINDOW_SECONDS = 15 * 60;
export const API_REQUEST_LIMIT = 600;
const EXPIRED_BUCKET_CLEANUP_BATCH = 100;

export async function checkApiRequestRateLimit(
  pool,
  clientAddress,
  requestLimit = API_REQUEST_LIMIT
) {
  const bucketHash = createHash('sha256')
    .update(`api:${clientAddress}`, 'utf8')
    .digest();
  const client = await pool.connect();
  let retryAfterSeconds = 0;

  try {
    await client.query('BEGIN');
    await client.query(
      `DELETE FROM api_request_rate_limits
       WHERE bucket_hash IN (
         SELECT bucket_hash FROM api_request_rate_limits
         WHERE expires_at <= now()
         ORDER BY expires_at
         LIMIT $1
       )`,
      [EXPIRED_BUCKET_CLEANUP_BATCH]
    );
    const { rows } = await client.query(
      `INSERT INTO api_request_rate_limits
         (bucket_hash, attempts, window_started_at, expires_at)
       VALUES ($1, 1, now(), now() + ($2 * interval '1 second'))
       ON CONFLICT (bucket_hash) DO UPDATE
       SET attempts = CASE
             WHEN api_request_rate_limits.expires_at <= now() THEN 1
             WHEN api_request_rate_limits.blocked_until IS NOT NULL
               THEN api_request_rate_limits.attempts
             ELSE api_request_rate_limits.attempts + 1
           END,
           window_started_at = CASE
             WHEN api_request_rate_limits.expires_at <= now() THEN now()
             ELSE api_request_rate_limits.window_started_at
           END,
           expires_at = CASE
             WHEN api_request_rate_limits.expires_at <= now()
               THEN now() + ($2 * interval '1 second')
             ELSE api_request_rate_limits.expires_at
           END,
           blocked_until = CASE
             WHEN api_request_rate_limits.expires_at <= now() THEN NULL
             WHEN api_request_rate_limits.blocked_until IS NOT NULL
               THEN api_request_rate_limits.blocked_until
             WHEN api_request_rate_limits.attempts >= $3
               THEN api_request_rate_limits.expires_at
             ELSE NULL
           END
       RETURNING CASE WHEN blocked_until IS NULL THEN 0
         ELSE GREATEST(1, ceil(extract(epoch FROM (blocked_until - now())))::integer)
       END AS "retryAfterSeconds"`,
      [bucketHash, WINDOW_SECONDS, requestLimit]
    );
    retryAfterSeconds = rows[0].retryAfterSeconds;
    await client.query('COMMIT');
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Preserve the original failure when the connection is already gone.
    }
    throw error;
  } finally {
    client.release();
  }

  return retryAfterSeconds || null;
}
