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

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function validateCredentials(email, password) {
  if (typeof email !== 'string' || email.length > 320 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    throw new AuthError('invalid_request', 400);
  }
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
  constructor(code, status) {
    super(code);
    this.name = 'AuthError';
    this.code = code;
    this.status = status;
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

export async function register(pool, { email, password, organizationName }) {
  validateCredentials(email, password);
  const cleanOrganizationName = typeof organizationName === 'string'
    ? organizationName.trim()
    : '';
  if (cleanOrganizationName.length < 1 || cleanOrganizationName.length > 160) {
    throw new AuthError('invalid_request', 400);
  }

  const normalizedEmail = normalizeEmail(email);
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

export async function login(pool, { email, password }) {
  validateCredentials(email, password);
  const { rows } = await pool.query(
    'SELECT id, email, email_verified_at, password_hash FROM users WHERE email = $1',
    [normalizeEmail(email)]
  );
  const user = rows[0];
  if (!user) {
    await derivePassword(password, Buffer.alloc(16));
    throw new AuthError('invalid_credentials', 401);
  }
  if (!await passwordMatches(password, user.password_hash)) {
    throw new AuthError('invalid_credentials', 401);
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const session = await createSession(client, user.id);
    const memberships = await client.query(
      `SELECT o.id AS organization_id, o.name, o.slug, m.role
       FROM organization_memberships m
       JOIN organizations o ON o.id = m.organization_id
       WHERE m.user_id = $1 ORDER BY o.created_at, o.id`,
      [user.id]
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

export async function revokeSession(pool, token) {
  const { rowCount } = await pool.query(
    'UPDATE auth_sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL',
    [tokenDigest(token)]
  );
  if (rowCount === 0) throw new AuthError('unauthorized', 401);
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
