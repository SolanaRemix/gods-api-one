import {
  createHash,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual
} from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const PASSWORD_HASH_BYTES = 64;
const PASSWORD_HASH_PREFIX = 'scrypt-v1';
const PASSWORD_MIN_LENGTH = 12;
const SESSION_LIFETIME_SECONDS = 60 * 60 * 24 * 30;
const SESSION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LOGIN_WINDOW_SECONDS = 15 * 60;
const LOGIN_LIMITS = { source: 120, sourceEmail: 5 };
const REGISTRATION_SOURCE_LIMIT = 20;
const EXPIRED_THROTTLE_CLEANUP_BATCH = 100;

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function validateCredentials(email, password) {
  if (typeof email !== 'string' || email.length > 320 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    throw new AuthError('invalid_request', 400);
  }
  validatePassword(password);
}

function validatePassword(password) {
  if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') < PASSWORD_MIN_LENGTH ||
      Buffer.byteLength(password, 'utf8') > 1024) {
    throw new AuthError('invalid_request', 400);
  }
}

async function derivePassword(password, salt) {
  return scrypt(password, salt, PASSWORD_HASH_BYTES, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

async function hashPassword(password) {
  const salt = randomBytes(16);
  const derived = await derivePassword(password, salt);
  return `${PASSWORD_HASH_PREFIX}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

async function passwordMatches(password, encodedHash) {
  const [version, saltText, hashText, extra] = encodedHash.split('$');
  if (version !== PASSWORD_HASH_PREFIX || !saltText || !hashText || extra !== undefined) {
    return false;
  }

  let salt;
  let expected;
  try {
    salt = Buffer.from(saltText, 'base64url');
    expected = Buffer.from(hashText, 'base64url');
  } catch {
    return false;
  }
  if (salt.length !== 16 || expected.length !== PASSWORD_HASH_BYTES) return false;

  const actual = await derivePassword(password, salt);
  return timingSafeEqual(actual, expected);
}

function tokenDigest(token) {
  return createHash('sha256').update(token, 'utf8').digest();
}

function createSlug(name) {
  const base = name.toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 48)
    .replace(/-$/g, '') || 'organization';
  return `${base}-${randomBytes(4).toString('hex')}`;
}

function publicUser(user, memberships = []) {
  return {
    id: user.id,
    email: user.email,
    emailVerified: user.email_verified_at !== null,
    organizations: memberships.map(({ organization_id, name, slug, role }) => ({
      id: organization_id,
      name,
      slug,
      role
    }))
  };
}

export class AuthError extends Error {
  constructor(code, status, retryAfterSeconds = null) {
    super(code);
    this.name = 'AuthError';
    this.code = code;
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function loginBucketHash(bucket) {
  return createHash('sha256').update(bucket, 'utf8').digest();
}

async function incrementLoginBucket(client, bucketHash, limit) {
  const { rows } = await client.query(
    `INSERT INTO auth_login_throttles
       (bucket_hash, attempts, window_started_at, expires_at)
     VALUES ($1, 1, now(), now() + ($2 * interval '1 second'))
     ON CONFLICT (bucket_hash) DO UPDATE
     SET attempts = CASE
           WHEN auth_login_throttles.expires_at <= now() THEN 1
           WHEN auth_login_throttles.blocked_until IS NOT NULL
             THEN auth_login_throttles.attempts
           ELSE auth_login_throttles.attempts + 1
         END,
         window_started_at = CASE
           WHEN auth_login_throttles.expires_at <= now() THEN now()
           ELSE auth_login_throttles.window_started_at
         END,
         expires_at = CASE
           WHEN auth_login_throttles.expires_at <= now()
             THEN now() + ($2 * interval '1 second')
           ELSE auth_login_throttles.expires_at
         END,
         blocked_until = CASE
           WHEN auth_login_throttles.expires_at <= now() THEN NULL
           WHEN auth_login_throttles.blocked_until IS NOT NULL
             THEN auth_login_throttles.blocked_until
           WHEN auth_login_throttles.attempts >= $3
             THEN auth_login_throttles.expires_at
           ELSE NULL
         END
     RETURNING attempts, blocked_until,
       CASE WHEN blocked_until IS NULL THEN 0
         ELSE GREATEST(1, ceil(extract(epoch FROM (blocked_until - now())))::integer)
       END AS "retryAfterSeconds"`,
    [bucketHash, LOGIN_WINDOW_SECONDS, limit]
  );
  return rows[0];
}

async function checkLoginRateLimit(pool, email, clientAddress) {
  const sourceHash = loginBucketHash(`source:${clientAddress}`);
  const sourceEmailHash = loginBucketHash(`source-email:${clientAddress}\0${email}`);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `DELETE FROM auth_login_throttles
       WHERE bucket_hash IN (
         SELECT bucket_hash FROM auth_login_throttles
         WHERE expires_at <= now()
         ORDER BY expires_at
         LIMIT $1
       )`,
      [EXPIRED_THROTTLE_CLEANUP_BATCH]
    );
    const source = await incrementLoginBucket(client, sourceHash, LOGIN_LIMITS.source);
    if (source.blocked_until) {
      await client.query('COMMIT');
      return source.retryAfterSeconds;
    }

    const sourceEmail = await incrementLoginBucket(
      client,
      sourceEmailHash,
      LOGIN_LIMITS.sourceEmail
    );
    await client.query('COMMIT');
    return sourceEmail.retryAfterSeconds || null;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function checkRegistrationRateLimit(pool, clientAddress) {
  const bucketHash = loginBucketHash(`registration:${clientAddress}`);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `DELETE FROM auth_login_throttles
       WHERE bucket_hash IN (
         SELECT bucket_hash FROM auth_login_throttles
         WHERE expires_at <= now()
         ORDER BY expires_at
         LIMIT $1
       )`,
      [EXPIRED_THROTTLE_CLEANUP_BATCH]
    );
    const source = await incrementLoginBucket(client, bucketHash, REGISTRATION_SOURCE_LIMIT);
    await client.query('COMMIT');
    return source.retryAfterSeconds || null;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function createSession(client, userId) {
  const token = randomBytes(32).toString('base64url');
  const tokenHash = tokenDigest(token);
  const { rows } = await client.query(
    `INSERT INTO auth_sessions (user_id, token_hash, expires_at)
     VALUES ($1, $2, now() + ($3 * interval '1 second'))
     RETURNING expires_at`,
    [userId, tokenHash, SESSION_LIFETIME_SECONDS]
  );
  return { token, expiresAt: rows[0].expires_at };
}

export async function register(pool, { email, password, organizationName }, clientAddress = 'unknown') {
  validateCredentials(email, password);
  const cleanOrganizationName = typeof organizationName === 'string'
    ? organizationName.trim()
    : '';
  if (cleanOrganizationName.length < 1 || cleanOrganizationName.length > 160) {
    throw new AuthError('invalid_request', 400);
  }

  const normalizedEmail = normalizeEmail(email);
  const retryAfterSeconds = await checkRegistrationRateLimit(pool, clientAddress);
  if (retryAfterSeconds) throw new AuthError('rate_limited', 429, retryAfterSeconds);
  const passwordHash = await hashPassword(password);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const userResult = await client.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email, email_verified_at',
      [normalizedEmail, passwordHash]
    );
    const user = userResult.rows[0];
    const organizationResult = await client.query(
      'INSERT INTO organizations (name, slug) VALUES ($1, $2) RETURNING id, name, slug',
      [cleanOrganizationName, createSlug(cleanOrganizationName)]
    );
    const organization = organizationResult.rows[0];
    await client.query(
      `INSERT INTO organization_memberships (organization_id, user_id, role)
       VALUES ($1, $2, 'OWNER')`,
      [organization.id, user.id]
    );
    const session = await createSession(client, user.id);
    await client.query('COMMIT');

    return {
      user: publicUser(user, [{ ...organization, organization_id: organization.id, role: 'OWNER' }]),
      ...session
    };
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505' && error.constraint === 'users_email_unique') {
      throw new AuthError('email_already_registered', 409);
    }
    throw error;
  } finally {
    client.release();
  }
}

export async function login(pool, { email, password }, clientAddress = 'unknown') {
  validateCredentials(email, password);
  const normalizedEmail = normalizeEmail(email);
  const sourceEmailHash = loginBucketHash(`source-email:${clientAddress}\0${normalizedEmail}`);
  const retryAfterSeconds = await checkLoginRateLimit(pool, normalizedEmail, clientAddress);
  if (retryAfterSeconds) throw new AuthError('rate_limited', 429, retryAfterSeconds);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT id, email, email_verified_at, password_hash
       FROM users WHERE email = $1 FOR UPDATE`,
      [normalizedEmail]
    );
    const user = rows[0];
    if (!user) {
      await derivePassword(password, Buffer.alloc(16));
      throw new AuthError('invalid_credentials', 401);
    }
    if (!await passwordMatches(password, user.password_hash)) {
      throw new AuthError('invalid_credentials', 401);
    }

    const session = await createSession(client, user.id);
    const memberships = await client.query(
      `SELECT o.id AS organization_id, o.name, o.slug, m.role
       FROM organization_memberships m
       JOIN organizations o ON o.id = m.organization_id
       WHERE m.user_id = $1 ORDER BY o.created_at, o.id`,
      [user.id]
    );
    await client.query(
      'DELETE FROM auth_login_throttles WHERE bucket_hash = $1',
      [sourceEmailHash]
    );
    await client.query('COMMIT');
    return { user: publicUser(user, memberships.rows), ...session };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export async function authenticate(pool, token) {
  const { rows } = await pool.query(
    `SELECT u.id, u.email, u.email_verified_at
     FROM auth_sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()`,
    [tokenDigest(token)]
  );
  if (rows.length === 0) throw new AuthError('unauthorized', 401);

  const user = rows[0];
  const memberships = await pool.query(
    `SELECT o.id AS organization_id, o.name, o.slug, m.role
     FROM organization_memberships m
     JOIN organizations o ON o.id = m.organization_id
     WHERE m.user_id = $1 ORDER BY o.created_at, o.id`,
    [user.id]
  );
  return publicUser(user, memberships.rows);
}

async function lockSessionOwner(client, tokenHash) {
  const { rows: sessionOwners } = await client.query(
    `SELECT user_id
     FROM auth_sessions
     WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()`,
    [tokenHash]
  );
  if (!sessionOwners[0]) throw new AuthError('unauthorized', 401);

  const userId = sessionOwners[0].user_id;
  const { rows: users } = await client.query(
    'SELECT id FROM users WHERE id = $1 FOR UPDATE',
    [userId]
  );
  if (!users[0]) throw new AuthError('unauthorized', 401);

  const { rows: activeSessions } = await client.query(
    `SELECT id
     FROM auth_sessions
     WHERE token_hash = $1 AND user_id = $2
       AND revoked_at IS NULL AND expires_at > now()
     FOR UPDATE`,
    [tokenHash, userId]
  );
  if (!activeSessions[0]) throw new AuthError('unauthorized', 401);
  return { userId, currentSessionId: activeSessions[0].id };
}

async function auditUserEvent(client, userId, action, resourceType, resourceId, requestId) {
  const { rows: memberships } = await client.query(
    'SELECT organization_id FROM organization_memberships WHERE user_id = $1',
    [userId]
  );
  if (memberships.length === 0) {
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, resource_type, resource_id, request_id)
       VALUES ($1, $2, $3, $4, $5)`,
      [userId, action, resourceType, resourceId, requestId]
    );
    return;
  }

  for (const { organization_id: organizationId } of memberships) {
    await client.query(
      `INSERT INTO audit_events
         (organization_id, actor_user_id, action, resource_type, resource_id, request_id)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [organizationId, userId, action, resourceType, resourceId, requestId]
    );
  }
}

export async function listActiveSessions(pool, token) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { userId, currentSessionId } = await lockSessionOwner(client, tokenDigest(token));
    const { rows } = await client.query(
      `SELECT id, created_at AS "createdAt", expires_at AS "expiresAt",
         (id = $2) AS "current"
       FROM auth_sessions
       WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
       ORDER BY created_at DESC, id`,
      [userId, currentSessionId]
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

export async function revokeUserSession(pool, token, sessionId, requestId) {
  if (typeof sessionId !== 'string' || !SESSION_ID_PATTERN.test(sessionId)) {
    throw new AuthError('invalid_request', 400);
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { userId } = await lockSessionOwner(client, tokenDigest(token));
    const { rows: targetSessions } = await client.query(
      `SELECT id
       FROM auth_sessions
       WHERE id = $1 AND user_id = $2
         AND revoked_at IS NULL AND expires_at > now()
       FOR UPDATE`,
      [sessionId, userId]
    );
    if (!targetSessions[0]) throw new AuthError('not_found', 404);

    await client.query(
      `UPDATE auth_sessions
       SET revoked_at = now()
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
      [sessionId, userId]
    );
    await auditUserEvent(
      client,
      userId,
      'auth.session.revoke',
      'session',
      sessionId,
      requestId
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export async function revokeSession(pool, token, requestId) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { userId, currentSessionId } = await lockSessionOwner(client, tokenDigest(token));
    await client.query(
      `UPDATE auth_sessions
       SET revoked_at = now()
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
      [currentSessionId, userId]
    );
    await auditUserEvent(
      client,
      userId,
      'auth.logout',
      'session',
      currentSessionId,
      requestId
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export async function changePassword(pool, token, { currentPassword, newPassword }, requestId) {
  validatePassword(currentPassword);
  validatePassword(newPassword);
  const tokenHash = tokenDigest(token);
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    const { rows: sessionOwners } = await client.query(
      `SELECT user_id
       FROM auth_sessions
       WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()`,
      [tokenHash]
    );
    if (!sessionOwners[0]) throw new AuthError('unauthorized', 401);

    const { rows: users } = await client.query(
      'SELECT id, password_hash FROM users WHERE id = $1 FOR UPDATE',
      [sessionOwners[0].user_id]
    );
    if (!users[0]) throw new AuthError('unauthorized', 401);
    const { rows: activeSessions } = await client.query(
      `SELECT id
       FROM auth_sessions
       WHERE token_hash = $1 AND user_id = $2
         AND revoked_at IS NULL AND expires_at > now()
       FOR UPDATE`,
      [tokenHash, users[0].id]
    );
    if (!activeSessions[0]) throw new AuthError('unauthorized', 401);
    if (!await passwordMatches(currentPassword, users[0].password_hash)) {
      throw new AuthError('invalid_credentials', 401);
    }

    const passwordHash = await hashPassword(newPassword);
    await client.query(
      'UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2',
      [passwordHash, users[0].id]
    );
    await client.query(
      `UPDATE auth_sessions
       SET revoked_at = now()
       WHERE user_id = $1 AND token_hash <> $2 AND revoked_at IS NULL`,
      [users[0].id, tokenHash]
    );

    await auditUserEvent(
      client,
      users[0].id,
      'auth.password.change',
      'user',
      users[0].id,
      requestId
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export function extractBearerToken(header) {
  if (typeof header !== 'string') throw new AuthError('unauthorized', 401);
  const [scheme, token, extra] = header.split(' ');
  if (scheme?.toLowerCase() !== 'bearer' || extra !== undefined ||
      typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    throw new AuthError('unauthorized', 401);
  }
  return token;
}
