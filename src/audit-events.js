import { AuthError } from './auth.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AUDIT_READER_ROLES = new Set(['OWNER', 'ADMIN']);
const DEFAULT_PAGE_SIZE = 50;
const MAX_PAGE_SIZE = 100;

function validateOrganizationId(organizationId) {
  if (typeof organizationId !== 'string' || !UUID_PATTERN.test(organizationId)) {
    throw new AuthError('invalid_request', 400);
  }
}

function parsePageSize(value) {
  if (value === null) return DEFAULT_PAGE_SIZE;
  if (!/^(?:[1-9]\d*)$/.test(value)) throw new AuthError('invalid_request', 400);
  const limit = Number(value);
  if (!Number.isSafeInteger(limit) || limit > MAX_PAGE_SIZE) {
    throw new AuthError('invalid_request', 400);
  }
  return limit;
}

function decodeCursor(cursor) {
  if (cursor === null) return null;
  if (cursor.length > 512 || !/^[A-Za-z0-9_-]+$/.test(cursor)) {
    throw new AuthError('invalid_request', 400);
  }

  let decoded;
  try {
    decoded = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new AuthError('invalid_request', 400);
  }
  const timestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
  const occurredAt = decoded?.occurredAt;
  if (!decoded || typeof decoded !== 'object' ||
      typeof occurredAt !== 'string' || !timestampPattern.test(occurredAt) ||
      !Number.isFinite(Date.parse(occurredAt)) ||
      new Date(occurredAt).toISOString() !== `${occurredAt.slice(0, 23)}Z` ||
      typeof decoded.id !== 'string' || !UUID_PATTERN.test(decoded.id)) {
    throw new AuthError('invalid_request', 400);
  }
  return decoded;
}

function encodeCursor(event) {
  return Buffer.from(JSON.stringify({
    occurredAt: event.occurredAt,
    id: event.id
  })).toString('base64url');
}

export async function listOrganizationAuditEvents(pool, userId, organizationId, options = {}) {
  validateOrganizationId(organizationId);
  const limit = parsePageSize(options.limit ?? null);
  const cursor = decodeCursor(options.cursor ?? null);
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    const { rows: memberships } = await client.query(
      `SELECT role
       FROM organization_memberships
       WHERE organization_id = $1 AND user_id = $2
       FOR SHARE`,
      [organizationId, userId]
    );
    if (!memberships[0]) throw new AuthError('not_found', 404);
    if (!AUDIT_READER_ROLES.has(memberships[0].role)) {
      throw new AuthError('forbidden', 403);
    }

    const { rows } = await client.query(
      `SELECT id, actor_user_id AS "actorUserId", action, resource_type AS "resourceType",
         resource_id AS "resourceId", request_id AS "requestId", details,
         to_char(occurred_at AT TIME ZONE 'UTC',
           'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "occurredAt"
       FROM audit_events
       WHERE organization_id = $1
         AND ($2::timestamptz IS NULL OR (occurred_at, id) < ($2::timestamptz, $3::uuid))
       ORDER BY occurred_at DESC, id DESC
       LIMIT $4`,
      [organizationId, cursor?.occurredAt ?? null, cursor?.id ?? null, limit + 1]
    );
    const hasMore = rows.length > limit;
    const events = hasMore ? rows.slice(0, limit) : rows;
    const nextCursor = hasMore ? encodeCursor(events.at(-1)) : null;
    await client.query('COMMIT');
    return { events, nextCursor };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
