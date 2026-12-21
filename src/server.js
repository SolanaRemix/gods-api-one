import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { Pool } from 'pg';
import {
  authenticate,
  AuthError,
  changePassword,
  extractBearerToken,
  listActiveSessions,
  login,
  register,
  revokeSession,
  revokeUserSession
} from './auth.js';
import { createProject, deleteProject, listProjects } from './projects.js';
import {
  createProjectApiKey,
  listProjectApiKeys,
  revokeProjectApiKey,
  verifyProjectApiKey
} from './api-keys.js';
import { createProjectEnvironment, listProjectEnvironments } from './environments.js';
import { listOrganizationAuditEvents } from './audit-events.js';
import { API_REQUEST_LIMIT, checkApiRequestRateLimit } from './api-rate-limit.js';
import { checkGatewayRateLimit } from './gateway-rate-limit.js';

const MAX_BODY_BYTES = 16 * 1024;
const READINESS_QUERY_TIMEOUT_MS = 2000;
const DATABASE_UNAVAILABLE_CODES = new Set([
  '53300',
  '57P01',
  '57P02',
  '57P03',
  'ECONNABORTED',
  'ECONNREFUSED',
  'ECONNRESET',
  'EHOSTDOWN',
  'EHOSTUNREACH',
  'ENETDOWN',
  'ENETUNREACH',
  'ENOTFOUND',
  'ETIMEDOUT',
  'EAI_AGAIN',
  'EPIPE'
]);
const AUTH_PATHS = new Map([
  ['/v1/auth/register', ['POST', 'register']],
  ['/v1/auth/login', ['POST', 'login']],
  ['/v1/auth/change-password', ['POST', 'changePassword']],
  ['/v1/auth/logout', ['POST', 'logout']],
  ['/v1/auth/me', ['GET', 'me']]
]);

function normalizeAddress(address) {
  return address?.startsWith('::ffff:') ? address.slice(7) : address;
}

export function getClientAddress(request, trustedProxyAddresses = []) {
  const peer = normalizeAddress(request.socket.remoteAddress) ?? 'unknown';
  if (!trustedProxyAddresses.includes(peer)) return peer;

  const forwardedAddresses = request.headers['x-forwarded-for']
    ?.split(',')
    .map((address) => normalizeAddress(address.trim()));
  if (forwardedAddresses?.length === 1 && isIP(forwardedAddresses[0])) {
    return forwardedAddresses[0];
  }
  throw new AuthError('client_address_unavailable', 503);
}

export function isSecureRequest(request, trustedProxyAddresses = []) {
  const peer = normalizeAddress(request.socket.remoteAddress);
  if (trustedProxyAddresses.includes(peer)) {
    return request.headers['x-forwarded-proto']?.toLowerCase() === 'https';
  }
  if (peer === '127.0.0.1' || peer === '::1') return true;

  return false;
}

function sendJson(response, status, body, headers = {}) {
  response.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/json',
    ...headers
  });
  response.end(JSON.stringify(body));
}

async function readJsonBody(request) {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers['content-type'] ?? '')) {
    throw new AuthError('unsupported_media_type', 415);
  }
  const contentLength = Number(request.headers['content-length'] ?? 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    throw new AuthError('request_too_large', 413);
  }
  const chunks = [];
  let size = 0;
  let tooLarge = false;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      tooLarge = true;
      chunks.length = 0;
    } else if (!tooLarge) {
      chunks.push(chunk);
    }
  }
  if (tooLarge) throw new AuthError('request_too_large', 413);
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!body || Array.isArray(body) || typeof body !== 'object') {
      throw new Error('Invalid JSON object');
    }
    return body;
  } catch {
    throw new AuthError('invalid_request', 400);
  }
}

function authUnavailable(response) {
  sendJson(response, 503, { error: 'authentication_unavailable' });
}

function sendDatabaseUnavailable(response, error, errorCode = 'authentication_unavailable') {
  const code = error?.code;
  const droppedConnection = code == null && error?.message === 'Connection terminated unexpectedly';
  const unavailableCode = typeof code === 'string' &&
    (code.startsWith('08') || DATABASE_UNAVAILABLE_CODES.has(code));
  if (!droppedConnection && !unavailableCode) {
    return false;
  }
  sendJson(response, 503, { error: errorCode });
  return true;
}

function isRateLimitedApiRoute(pathname) {
  return pathname === '/v1/gateway/invoke' ||
    AUTH_PATHS.has(pathname) ||
    pathname === '/v1/auth/sessions' ||
    /^\/v1\/auth\/sessions\/[0-9a-f-]{36}$/i.test(pathname) ||
    pathname === '/v1/projects' ||
    /^\/v1\/projects\/[0-9a-f-]{36}$/i.test(pathname) ||
    /^\/v1\/projects\/[0-9a-f-]{36}\/(?:api-keys(?:\/[0-9a-f-]{36})?|environments)$/i
      .test(pathname) ||
    /^\/v1\/organizations\/[0-9a-f-]{36}\/audit-events$/i.test(pathname);
}

async function enforceApiRequestLimit(
  pool,
  request,
  response,
  trustedProxyAddresses,
  requestLimit,
  errorCode
) {
  try {
    const clientAddress = getClientAddress(request, trustedProxyAddresses);
    const retryAfterSeconds = await checkApiRequestRateLimit(pool, clientAddress, requestLimit);
    if (retryAfterSeconds) {
      sendJson(
        response,
        429,
        { error: 'rate_limited' },
        { 'retry-after': String(retryAfterSeconds) }
      );
      return true;
    }
    return false;
  } catch (error) {
    if (error instanceof AuthError) {
      sendJson(response, error.status, { error: error.code });
    } else if (!sendDatabaseUnavailable(response, error, errorCode)) {
      sendJson(response, 500, { error: 'internal_error' });
    }
    return true;
  }
}

export function createApiServer({
  pool = null,
  trustedProxyAddresses = [],
  apiRequestLimit = API_REQUEST_LIMIT
} = {}) {
  if (!Number.isInteger(apiRequestLimit) || apiRequestLimit < 1) {
    throw new TypeError('apiRequestLimit must be a positive integer');
  }
  let pendingReadiness = null;
  async function checkReadiness() {
    if (pendingReadiness) return pendingReadiness.result;
    // Keep at most one queued acquisition after a timeout; release it if it arrives late.
    const probe = {};
    pendingReadiness = probe;
    let client;
    let timedOut = false;
    let timer;
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => {
        timedOut = true;
        if (client) {
          client.release(true);
          client = null;
          if (pendingReadiness === probe) pendingReadiness = null;
        }
        resolve(false);
      }, READINESS_QUERY_TIMEOUT_MS);
    });
    const work = (async () => {
      let failed = false;
      try {
        const acquired = await pool.connect();
        if (timedOut) {
          acquired.release();
          return false;
        }
        client = acquired;
        await client.query({ text: 'SELECT 1', query_timeout: READINESS_QUERY_TIMEOUT_MS });
        return true;
      } catch {
        failed = true;
        return false;
      } finally {
        if (client) client.release(failed);
        if (pendingReadiness === probe) pendingReadiness = null;
      }
    })();
    probe.result = Promise.race([timeout, work]);
    const result = await probe.result;
    clearTimeout(timer);
    return result;
  }
  return createServer(async (request, response) => {
    let requestUrl;
    try {
      requestUrl = new URL(request.url ?? '/', 'http://localhost');
    } catch {
      sendJson(response, 400, { error: 'invalid_request' });
      return;
    }
    const pathname = requestUrl.pathname;

    if (pathname === '/v1/ready') {
      if (request.method !== 'GET') {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'GET' });
        return;
      }
      if (!pool) {
        sendJson(response, 503, { status: 'not_ready', error: 'dependency_unavailable' });
        return;
      }
      if (await checkReadiness()) {
        sendJson(response, 200, { status: 'ready' });
      } else {
        sendJson(response, 503, { status: 'not_ready', error: 'dependency_unavailable' });
      }
      return;
    }

    if (pathname === '/v1/health' && request.method === 'GET') {
      sendJson(response, 200, {
        status: 'ok',
        service: 'gods-api-one',
        apiVersion: 'v1'
      });
      return;
    }

    if (pool && isRateLimitedApiRoute(pathname) &&
        isSecureRequest(request, trustedProxyAddresses)) {
      const errorCode = pathname === '/v1/gateway/invoke'
        ? 'gateway_unavailable'
        : 'authentication_unavailable';
      if (await enforceApiRequestLimit(
        pool,
        request,
        response,
        trustedProxyAddresses,
        apiRequestLimit,
        errorCode
      )) return;
    }

    if (pathname === '/v1/gateway/invoke') {
      if (request.method !== 'POST') {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'POST' });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        sendJson(response, 503, { error: 'gateway_unavailable' });
        return;
      }

      try {
        const clientAddress = getClientAddress(request, trustedProxyAddresses);
        const retryAfterSeconds = await checkGatewayRateLimit(pool, clientAddress);
        if (retryAfterSeconds) {
          sendJson(
            response,
            429,
            { error: 'rate_limited' },
            { 'retry-after': String(retryAfterSeconds) }
          );
          return;
        }
        const apiKey = await verifyProjectApiKey(pool, request.headers.authorization);
        if (!apiKey) {
          sendJson(response, 401, { error: 'invalid_api_key' });
          return;
        }
        if (!apiKey.scopes.includes('gateway:invoke')) {
          sendJson(response, 403, { error: 'insufficient_scope' });
          return;
        }
        await readJsonBody(request);
        sendJson(response, 501, { error: 'provider_not_configured' });
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(response, error.status, { error: error.code });
          return;
        }
        sendJson(response, 503, { error: 'gateway_unavailable' });
      }
      return;
    }

    const projectRoute = /^\/v1\/projects\/([0-9a-f-]{36})$/i.exec(pathname);
    if (projectRoute) {
      if (request.method !== 'DELETE') {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'DELETE' });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        authUnavailable(response);
        return;
      }

      try {
        const token = extractBearerToken(request.headers.authorization);
        const user = await authenticate(pool, token);
        await deleteProject(pool, user.id, projectRoute[1], randomUUID());
        response.writeHead(204, { 'cache-control': 'no-store' });
        response.end();
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(response, error.status, { error: error.code });
          return;
        }
        if (sendDatabaseUnavailable(response, error)) return;
        sendJson(response, 500, { error: 'internal_error' });
      }
      return;
    }

    const apiKeyRoute = /^\/v1\/projects\/([0-9a-f-]{36})\/api-keys(?:\/([0-9a-f-]{36}))?$/i
      .exec(pathname);
    if (apiKeyRoute) {
      const [, projectId, keyId] = apiKeyRoute;
      const method = keyId ? 'DELETE' : request.method === 'POST' ? 'POST' : 'GET';
      if ((!keyId && !['GET', 'POST'].includes(request.method)) ||
          (keyId && request.method !== 'DELETE')) {
        sendJson(response, 405, { error: 'method_not_allowed' }, {
          allow: keyId ? 'DELETE' : 'GET, POST'
        });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        authUnavailable(response);
        return;
      }

      try {
        const token = extractBearerToken(request.headers.authorization);
        const user = await authenticate(pool, token);
        if (method === 'POST') {
          const apiKey = await createProjectApiKey(
            pool,
            user.id,
            projectId,
            await readJsonBody(request),
            randomUUID()
          );
          sendJson(response, 201, { apiKey });
          return;
        }
        if (method === 'GET') {
          const apiKeys = await listProjectApiKeys(pool, user.id, projectId);
          sendJson(response, 200, { apiKeys });
          return;
        }
        await revokeProjectApiKey(pool, user.id, projectId, keyId, randomUUID());
        response.writeHead(204, { 'cache-control': 'no-store' });
        response.end();
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(response, error.status, { error: error.code });
          return;
        }
        if (sendDatabaseUnavailable(response, error)) return;
        sendJson(response, 500, { error: 'internal_error' });
      }
      return;
    }

    const environmentRoute = /^\/v1\/projects\/([0-9a-f-]{36})\/environments$/i.exec(pathname);
    if (environmentRoute) {
      const [, projectId] = environmentRoute;
      if (!['GET', 'POST'].includes(request.method)) {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'GET, POST' });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        authUnavailable(response);
        return;
      }

      try {
        const token = extractBearerToken(request.headers.authorization);
        const user = await authenticate(pool, token);
        if (request.method === 'GET') {
          const environments = await listProjectEnvironments(pool, user.id, projectId);
          sendJson(response, 200, { environments });
          return;
        }
        const environment = await createProjectEnvironment(
          pool,
          user.id,
          projectId,
          await readJsonBody(request),
          randomUUID()
        );
        sendJson(response, 201, { environment });
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(response, error.status, { error: error.code });
          return;
        }
        if (sendDatabaseUnavailable(response, error)) return;
        sendJson(response, 500, { error: 'internal_error' });
      }
      return;
    }

    if (pathname === '/v1/projects') {
      if (!['GET', 'POST'].includes(request.method)) {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'GET, POST' });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        authUnavailable(response);
        return;
      }

      try {
        const token = extractBearerToken(request.headers.authorization);
        const user = await authenticate(pool, token);
        if (request.method === 'GET') {
          const projects = await listProjects(
            pool,
            user.id,
            requestUrl.searchParams.get('organizationId')
          );
          sendJson(response, 200, { projects });
          return;
        }
        const project = await createProject(
          pool,
          user.id,
          await readJsonBody(request),
          randomUUID()
        );
        sendJson(response, 201, { project });
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(response, error.status, { error: error.code });
          return;
        }
        if (sendDatabaseUnavailable(response, error)) return;
        sendJson(response, 500, { error: 'internal_error' });
      }
      return;
    }

    const auditEventsRoute = /^\/v1\/organizations\/([0-9a-f-]{36})\/audit-events$/i
      .exec(pathname);
    if (auditEventsRoute) {
      const [, organizationId] = auditEventsRoute;
      if (request.method !== 'GET') {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'GET' });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        authUnavailable(response);
        return;
      }

      try {
        const token = extractBearerToken(request.headers.authorization);
        const user = await authenticate(pool, token);
        const { events, nextCursor } = await listOrganizationAuditEvents(
          pool,
          user.id,
          organizationId,
          {
            limit: requestUrl.searchParams.get('limit'),
            cursor: requestUrl.searchParams.get('cursor')
          }
        );
        sendJson(response, 200, { events, nextCursor });
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(response, error.status, { error: error.code });
          return;
        }
        if (sendDatabaseUnavailable(response, error)) return;
        sendJson(response, 500, { error: 'internal_error' });
      }
      return;
    }

    const sessionsRoute = /^\/v1\/auth\/sessions(?:\/([0-9a-f-]{36}))?$/i.exec(pathname);
    if (sessionsRoute) {
      const sessionId = sessionsRoute[1];
      const method = sessionId ? 'DELETE' : 'GET';
      if (request.method !== method) {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: method });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        authUnavailable(response);
        return;
      }

      try {
        const token = extractBearerToken(request.headers.authorization);
        if (method === 'GET') {
          const sessions = await listActiveSessions(pool, token);
          sendJson(response, 200, { sessions });
          return;
        }
        await revokeUserSession(pool, token, sessionId, randomUUID());
        response.writeHead(204, { 'cache-control': 'no-store' });
        response.end();
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(response, error.status, { error: error.code });
          return;
        }
        if (sendDatabaseUnavailable(response, error)) return;
        sendJson(response, 500, { error: 'internal_error' });
      }
      return;
    }

    const authRoute = AUTH_PATHS.get(pathname);
    if (authRoute) {
      const [method, action] = authRoute;
      if (request.method !== method) {
        sendJson(response, 405, { error: 'method_not_allowed' }, { allow: method });
        return;
      }
      if (!isSecureRequest(request, trustedProxyAddresses)) {
        sendJson(response, 403, { error: 'https_required' });
        return;
      }
      if (!pool) {
        authUnavailable(response);
        return;
      }

      try {
        if (action === 'register') {
          const result = await register(
            pool,
            await readJsonBody(request),
            getClientAddress(request, trustedProxyAddresses)
          );
          sendJson(response, 201, result);
          return;
        }
        if (action === 'login') {
          const result = await login(
            pool,
            await readJsonBody(request),
            getClientAddress(request, trustedProxyAddresses)
          );
          sendJson(response, 200, result);
          return;
        }

        const token = extractBearerToken(request.headers.authorization);
        if (action === 'logout') {
          await revokeSession(pool, token, randomUUID());
          response.writeHead(204, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        if (action === 'changePassword') {
          await changePassword(pool, token, await readJsonBody(request), randomUUID());
          response.writeHead(204, { 'cache-control': 'no-store' });
          response.end();
          return;
        }

        sendJson(response, 200, { user: await authenticate(pool, token) });
      } catch (error) {
        if (error instanceof AuthError) {
          sendJson(
            response,
            error.status,
            { error: error.code },
            error.retryAfterSeconds ? { 'retry-after': String(error.retryAfterSeconds) } : {}
          );
          return;
        }
        if (sendDatabaseUnavailable(response, error)) return;
        sendJson(response, 500, { error: 'internal_error' });
      }
      return;
    }

    if (pathname === '/v1/health' || pathname === '/v1/ready') {
      sendJson(response, 405, { error: 'method_not_allowed' }, { allow: 'GET' });
      return;
    }

    sendJson(response, 404, { error: 'not_found' });
  });
}

export function createDatabasePool(connectionString) {
  const pool = new Pool({ connectionString });
  pool.on('error', () => {
    process.stderr.write('Idle database connection error\n');
  });
  return pool;
}

function start() {
  const port = Number(process.env.PORT ?? 3000);
  const host = process.env.HOST ?? '127.0.0.1';

  if (!Number.isInteger(port) || port < 0 || port > 65535 || host.length === 0) {
    throw new Error('PORT must be an integer from 0 to 65535 and HOST must not be empty');
  }

  const pool = process.env.DATABASE_URL
    ? createDatabasePool(process.env.DATABASE_URL)
    : null;
  const trustedProxyAddresses = (process.env.TRUSTED_PROXY_ADDRESSES ?? '')
    .split(',')
    .map((address) => normalizeAddress(address.trim()))
    .filter(Boolean);
  const server = createApiServer({ pool, trustedProxyAddresses });
  server.listen(port, host, () => {
    const address = server.address();
    process.stdout.write(`GODS API ONE listening on ${host}:${address.port}\n`);
  });
  server.on('close', () => pool?.end());
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  start();
}
