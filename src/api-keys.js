import { createHash, randomBytes } from 'node:crypto';
import { AuthError } from './auth.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KEY_MANAGEMENT_ROLES = new Set(['OWNER', 'ADMIN', 'DEVELOPER']);
const ENVIRONMENTS = new Set(['DEVELOPMENT', 'STAGING', 'PRODUCTION']);
const API_KEY_SCOPES = new Set(['gateway:invoke']);
const API_KEY_PREFIX = 'gods_';
const MAX_KEY_LIFETIME_MS = 365 * 24 * 60 * 60 * 1000;

function hashToken(token) {
  return createHash('sha256').update(token, 'utf8').digest();
}

function validateUuid(value) {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw new AuthError('invalid_request', 400);
  }
}

function validateName(name) {
  const normalized = typeof name === 'string' ? name.trim() : '';
  if (normalized.length < 1 || normalized.length > 100) {
    throw new AuthError('invalid_request', 400);
  }
  return normalized;
}

function validateEnvironment(environment) {
  const normalized = environment ?? 'DEVELOPMENT';
  if (!ENVIRONMENTS.has(normalized)) throw new AuthError('invalid_request', 400);
  return normalized;
}

function validateScopes(scopes) {
  const requested = scopes ?? ['gateway:invoke'];
  if (!Array.isArray(requested) || requested.length === 0 ||
      requested.some((scope) => typeof scope !== 'string' || !API_KEY_SCOPES.has(scope)) ||
      new Set(requested).size !== requested.length) {
    throw new AuthError('invalid_request', 400);
  }
  return requested;
}

function validateExpiry(expiresAt) {
  if (expiresAt === undefined || expiresAt === null) return null;
  if (typeof expiresAt !== 'string') throw new AuthError('invalid_request', 400);

  const timestamp = Date.parse(expiresAt);
  const now = Date.now();
  if (!Number.isFinite(timestamp) || timestamp <= now ||
      timestamp > now + MAX_KEY_LIFETIME_MS) {
    throw new AuthError('invalid_request', 400);
  }
  return new Date(timestamp).toISOString();
}

async function assertProjectRole(client, userId, projectId, allowedRoles = KEY_MANAGEMENT_ROLES) {
  const { rows } = await client.query(
    `SELECT p.organization_id, m.role
     FROM projects p
     JOIN organization_memberships m ON m.organization_id = p.organization_id
     WHERE p.id = $1 AND m.user_id = $2
     FOR SHARE OF p, m`,
    [projectId, userId]
  );
  const row = rows[0];
  if (!row) throw new AuthError('not_found', 404);
  if (!allowedRoles.has(row.role)) throw new AuthError('forbidden', 403);
  return row.organization_id;
}

export async function createProjectApiKey(pool, userId, projectId, input, requestId) {
  validateUuid(projectId);
  const name = validateName(input?.name);
  const environment = validateEnvironment(input?.environment);
  const scopes = validateScopes(input?.scopes);
  const expiresAt = validateExpiry(input?.expiresAt);
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    const organizationId = await assertProjectRole(client, userId, projectId);
    const { rows: environments } = await client.query(
      'SELECT 1 FROM project_environments WHERE project_id = $1 AND environment = $2 FOR SHARE',
      [projectId, environment]
    );
    if (environments.length === 0) throw new AuthError('invalid_environment', 409);

    const token = `${API_KEY_PREFIX}${randomBytes(32).toString('base64url')}`;
    const tokenHash = hashToken(token);
    const { rows } = await client.query(
      `INSERT INTO project_api_keys
        (organization_id, project_id, environment, name, token_hash, token_prefix,
         created_by_user_id, scopes, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING id, project_id AS "projectId", environment, name,
         token_prefix AS prefix, scopes, created_at AS "createdAt", expires_at AS "expiresAt"`,
      [organizationId, projectId, environment, name, tokenHash, token.slice(0, 12), userId, scopes, expiresAt]
    );
    const apiKey = rows[0];
    await client.query(
      `INSERT INTO audit_events
        (organization_id, actor_user_id, action, resource_type, resource_id, request_id)
       VALUES ($1, $2, 'api_key.create', 'api_key', $3, $4)`,
      [organizationId, userId, apiKey.id, requestId]
    );
    await client.query('COMMIT');
    return { ...apiKey, token };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export async function listProjectApiKeys(pool, userId, projectId) {
  validateUuid(projectId);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await assertProjectRole(client, userId, projectId);
    const { rows } = await client.query(
      `SELECT id, project_id AS "projectId", environment, name,
        token_prefix AS prefix, scopes, created_at AS "createdAt",
        last_used_at AS "lastUsedAt", expires_at AS "expiresAt",
        revoked_at AS "revokedAt"
       FROM project_api_keys
       WHERE project_id = $1
       ORDER BY created_at DESC, id`,
      [projectId]
    );
    await client.query('COMMIT');
    return rows;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export async function revokeProjectApiKey(pool, userId, projectId, keyId, requestId) {
  validateUuid(projectId);
  validateUuid(keyId);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const organizationId = await assertProjectRole(client, userId, projectId);
    const { rowCount } = await client.query(
      `UPDATE project_api_keys
       SET revoked_at = now()
       WHERE id = $1 AND project_id = $2 AND revoked_at IS NULL`,
      [keyId, projectId]
    );
    if (rowCount === 0) throw new AuthError('not_found', 404);
    await client.query(
      `INSERT INTO audit_events
        (organization_id, actor_user_id, action, resource_type, resource_id, request_id)
       VALUES ($1, $2, 'api_key.revoke', 'api_key', $3, $4)`,
      [organizationId, userId, keyId, requestId]
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export function extractApiKey(authorization) {
  if (typeof authorization !== 'string') return null;
  const [scheme, token, extra] = authorization.split(' ');
  if (scheme?.toLowerCase() !== 'bearer' || extra !== undefined ||
      typeof token !== 'string' || !/^gods_[A-Za-z0-9_-]{43}$/.test(token)) {
    return null;
  }
  return { token, tokenHash: hashToken(token) };
}

export async function verifyProjectApiKey(pool, authorization) {
  const parsed = extractApiKey(authorization);
  if (!parsed) return null;
  const { rows } = await pool.query(
    `UPDATE project_api_keys
     SET last_used_at = now()
     WHERE token_hash = $1 AND revoked_at IS NULL
       AND (expires_at IS NULL OR expires_at > now())
     RETURNING id AS "keyId", organization_id AS "organizationId",
       project_id AS "projectId", environment, scopes, token_prefix AS prefix`,
    [parsed.tokenHash]
  );
  return rows[0] ?? null;
}
