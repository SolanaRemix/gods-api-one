import assert from 'node:assert/strict';
import { request } from 'node:http';
import { after, before, describe, it } from 'node:test';
import { createApiServer, createDatabasePool, getClientAddress, isSecureRequest } from '../src/server.js';

describe('GET /v1/health', () => {
  let server;
  let baseUrl;

  before(async () => {
    server = createApiServer();
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });

    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    if (server?.listening) {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('returns an uncached JSON health response', async () => {
    const response = await fetch(`${baseUrl}/v1/health`);

    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /application\/json/);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await response.json(), {
      status: 'ok',
      service: 'gods-api-one',
      apiVersion: 'v1'
    });
  });

  it('reports database readiness separately from process health', async () => {
    const response = await fetch(`${baseUrl}/v1/ready`);
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await response.json(), {
      status: 'not_ready',
      error: 'dependency_unavailable'
    });
  });

  it('bounds readiness acquisition and releases a late client without starting a query', async () => {
    let acquire;
    let attempts = 0;
    let releases = 0;
    const readinessServer = createApiServer({
      pool: {
        connect: () => {
          attempts++;
          return new Promise((resolve) => { acquire = resolve; });
        }
      }
    });
    await new Promise((resolve) => readinessServer.listen(0, '127.0.0.1', resolve));
    try {
      const url = `http://127.0.0.1:${readinessServer.address().port}/v1/ready`;
      const start = Date.now();
      const response = await fetch(url);
      assert.equal(response.status, 503);
      assert.ok(Date.now() - start < 3000);
      assert.equal((await fetch(url)).status, 503);
      assert.equal(attempts, 1);
      acquire({
        query: () => assert.fail('late acquisition must not start a query'),
        release: () => { releases++; }
      });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(releases, 1);
    } finally {
      await new Promise((resolve, reject) => {
        readinessServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('destroys a readiness client when its query exceeds the deadline', async () => {
    const releases = [];
    let rejectQuery;
    const readinessServer = createApiServer({
      pool: {
        connect: async () => ({
          query: () => new Promise((resolve, reject) => { rejectQuery = reject; }),
          release: (destroy) => releases.push(destroy)
        })
      }
    });
    await new Promise((resolve) => readinessServer.listen(0, '127.0.0.1', resolve));
    try {
      const start = Date.now();
      const response = await fetch(`http://127.0.0.1:${readinessServer.address().port}/v1/ready`);
      assert.equal(response.status, 503);
      assert.ok(Date.now() - start < 3000);
      assert.deepEqual(releases, [true]);
      rejectQuery(new Error('connection closed'));
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(releases, [true]);
    } finally {
      await new Promise((resolve, reject) => {
        readinessServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('shares an in-flight readiness query between concurrent requests', async () => {
    let finishQuery;
    let queryStarted;
    const started = new Promise((resolve) => { queryStarted = resolve; });
    let attempts = 0;
    const readinessServer = createApiServer({
      pool: {
        connect: async () => {
          attempts++;
          return {
            query: () => {
              queryStarted();
              return new Promise((resolve) => { finishQuery = resolve; });
            },
            release() {}
          };
        }
      }
    });
    await new Promise((resolve) => readinessServer.listen(0, '127.0.0.1', resolve));
    try {
      const url = `http://127.0.0.1:${readinessServer.address().port}/v1/ready`;
      const first = fetch(url);
      await started;
      const second = fetch(url);
      await new Promise((resolve) => readinessServer.once('request', resolve));
      finishQuery();
      const responses = await Promise.all([first, second]);
      assert.deepEqual(responses.map((response) => response.status), [200, 200]);
      assert.equal(attempts, 1);
    } finally {
      await new Promise((resolve, reject) => {
        readinessServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('handles idle pool errors without logging database diagnostics', async (t) => {
    const messages = [];
    t.mock.method(process.stderr, 'write', (message) => { messages.push(message); return true; });
    const pool = createDatabasePool('postgres://localhost/example');
    try {
      pool.emit('error', new Error('private database diagnostic'));
      assert.deepEqual(messages, ['Idle database connection error\n']);
    } finally {
      await pool.end();
    }
  });

  it('reports an unavailable readiness query without exposing diagnostics', async () => {
    let readinessQuery;
    const failingServer = createApiServer({
      pool: {
        connect: async () => ({
          query: async (query) => {
            readinessQuery = query;
            throw new Error('private database diagnostic');
          },
          release() {}
        })
      }
    });
    await new Promise((resolve, reject) => {
      failingServer.once('error', reject);
      failingServer.listen(0, '127.0.0.1', resolve);
    });
    try {
      const failedDependency = await fetch(
        `http://127.0.0.1:${failingServer.address().port}/v1/ready`
      );
      assert.equal(failedDependency.status, 503);
      assert.deepEqual(await failedDependency.json(), {
        status: 'not_ready',
        error: 'dependency_unavailable'
      });
      assert.deepEqual(readinessQuery, { text: 'SELECT 1', query_timeout: 2000 });
    } finally {
      await new Promise((resolve, reject) => {
        failingServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  describe('authentication transport security', () => {
    it('allows loopback development requests but does not claim direct TLS support', () => {
      assert.equal(isSecureRequest({
        socket: { encrypted: true, remoteAddress: '203.0.113.8' },
        headers: {}
      }), false);
      assert.equal(isSecureRequest({
        socket: { encrypted: false, remoteAddress: '::ffff:127.0.0.1' },
        headers: {}
      }), true);
    });

    it('trusts forwarded HTTPS only from an explicitly configured proxy address', () => {
      const request = {
        socket: { encrypted: false, remoteAddress: '10.0.0.12' },
        headers: { 'x-forwarded-proto': 'https' }
      };

      assert.equal(isSecureRequest(request), false);
      assert.equal(isSecureRequest(request, ['10.0.0.12']), true);
      assert.equal(isSecureRequest({
        ...request,
        headers: { 'x-forwarded-proto': 'http' }
      }, ['10.0.0.12']), false);
      for (const protocol of [undefined, 'http', 'https']) {
        assert.equal(isSecureRequest({
          socket: { remoteAddress: '::ffff:127.0.0.1' },
          headers: protocol ? { 'x-forwarded-proto': protocol } : {}
        }, ['127.0.0.1']), protocol === 'https');
      }
    });

    it('uses a single valid forwarded client address only from a trusted proxy', () => {
      const request = {
        socket: { remoteAddress: '10.0.0.2' },
        headers: { 'x-forwarded-for': '198.51.100.8' }
      };
      assert.equal(getClientAddress(request), '10.0.0.2');
      assert.equal(getClientAddress(request, ['10.0.0.2']), '198.51.100.8');
      request.headers['x-forwarded-for'] = '198.51.100.8, 203.0.113.9';
      assert.throws(
        () => getClientAddress(request, ['10.0.0.2']),
        { code: 'client_address_unavailable', status: 503 }
      );
      request.headers['x-forwarded-for'] = 'not-an-address';
      assert.throws(
        () => getClientAddress(request, ['10.0.0.2']),
        { code: 'client_address_unavailable', status: 503 }
      );
      delete request.headers['x-forwarded-for'];
      assert.throws(
        () => getClientAddress(request, ['10.0.0.2']),
        { code: 'client_address_unavailable', status: 503 }
      );
    });
  });

  it('returns 404 for paths that are not implemented', async () => {
    const response = await fetch(`${baseUrl}/v1/providers`);

    assert.equal(response.status, 404);
    assert.deepEqual(await response.json(), { error: 'not_found' });
  });

  it('rejects malformed request targets without stopping the server', async () => {
    const response = await new Promise((resolve, reject) => {
      const req = request(`${baseUrl}/`, { path: '//' }, (res) => {
        let body = '';
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(body) }));
      });
      req.on('error', reject);
      req.end();
    });
    assert.deepEqual(response, { status: 400, body: { error: 'invalid_request' } });
    assert.equal((await fetch(`${baseUrl}/v1/health`)).status, 200);
  });

  it('rejects insecure requests from a trusted loopback proxy', async () => {
    const proxyServer = createApiServer({ trustedProxyAddresses: ['127.0.0.1'] });
    await new Promise((resolve) => proxyServer.listen(0, '127.0.0.1', resolve));
    try {
      const url = `http://127.0.0.1:${proxyServer.address().port}/v1/auth/login`;
      for (const protocol of [undefined, 'http', 'https']) {
        const response = await fetch(url, {
          method: 'POST',
          headers: protocol ? { 'x-forwarded-proto': protocol } : {}
        });
        assert.equal(response.status, protocol === 'https' ? 503 : 403);
      }
    } finally {
      await new Promise((resolve, reject) => {
        proxyServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('rejects methods other than GET on health and readiness paths', async () => {
    const response = await fetch(`${baseUrl}/v1/health`, { method: 'POST' });
    assert.equal(response.status, 405);
    assert.equal(response.headers.get('allow'), 'GET');
    const readiness = await fetch(`${baseUrl}/v1/ready`, { method: 'POST' });
    assert.equal(readiness.status, 405);
    assert.equal(readiness.headers.get('allow'), 'GET');
    assert.deepEqual(await response.json(), { error: 'method_not_allowed' });
  });

  it('requires an invocation method and a configured database for the gateway boundary', async () => {
    const wrongMethod = await fetch(`${baseUrl}/v1/gateway/invoke`);
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.get('allow'), 'POST');

    const unavailable = await fetch(`${baseUrl}/v1/gateway/invoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}'
    });
    assert.equal(unavailable.status, 503);
    assert.deepEqual(await unavailable.json(), { error: 'gateway_unavailable' });
  });

  it('requires the correct methods and a database for session management', async () => {
    const wrongCollectionMethod = await fetch(`${baseUrl}/v1/auth/sessions`, {
      method: 'POST'
    });
    assert.equal(wrongCollectionMethod.status, 405);
    assert.equal(wrongCollectionMethod.headers.get('allow'), 'GET');

    const unavailableList = await fetch(`${baseUrl}/v1/auth/sessions`);
    assert.equal(unavailableList.status, 503);
    assert.deepEqual(await unavailableList.json(), { error: 'authentication_unavailable' });

    const sessionId = '123e4567-e89b-12d3-a456-426614174000';
    const wrongItemMethod = await fetch(`${baseUrl}/v1/auth/sessions/${sessionId}`);
    assert.equal(wrongItemMethod.status, 405);
    assert.equal(wrongItemMethod.headers.get('allow'), 'DELETE');
  });

  it('maps session database connection failures to an unavailable response', async () => {
    const databaseError = Object.assign(new Error('private database diagnostic'), {
      code: '08006'
    });
    const databaseServer = createApiServer({
      pool: { connect: async () => { throw databaseError; } }
    });
    await new Promise((resolve, reject) => {
      databaseServer.once('error', reject);
      databaseServer.listen(0, '127.0.0.1', resolve);
    });
    try {
      const base = `http://127.0.0.1:${databaseServer.address().port}/v1/auth/sessions`;
      const headers = { authorization: 'Bear' + 'er ' + 'a'.repeat(43) };
      for (const [url, options] of [
        [base, { headers }],
        [`${base}/123e4567-e89b-12d3-a456-426614174000`, {
          method: 'DELETE',
          headers
        }]
      ]) {
        const response = await fetch(url, options);
        assert.equal(response.status, 503);
        assert.deepEqual(await response.json(), { error: 'authentication_unavailable' });
      }
    } finally {
      await new Promise((resolve, reject) => {
        databaseServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('maps database connection and availability failures across all data routes', async () => {
    const userId = '123e4567-e89b-12d3-a456-426614174000';
    const projectId = '123e4567-e89b-12d3-a456-426614174001';
    const organizationId = '123e4567-e89b-12d3-a456-426614174002';
    const sessionId = '123e4567-e89b-12d3-a456-426614174003';
    const apiKeyId = '123e4567-e89b-12d3-a456-426614174004';
    const sessionToken = 'a'.repeat(43);
    const authHeader = 'Bear' + 'er ' + sessionToken;
    const requests = [
      ['POST', '/v1/auth/register', {
        email: 'outage@example.test',
        password: 'a sufficiently long password',
        organizationName: 'Outage workspace'
      }],
      ['POST', '/v1/auth/login', {
        email: 'outage@example.test',
        password: 'a sufficiently long password'
      }],
      ['POST', '/v1/auth/logout', undefined, authHeader],
      ['POST', '/v1/auth/change-password', {
        currentPassword: 'a sufficiently long password',
        newPassword: 'another sufficiently long password'
      }, authHeader],
      ['GET', '/v1/auth/sessions', undefined, authHeader],
      ['DELETE', `/v1/auth/sessions/${sessionId}`, undefined, authHeader],
      ['GET', `/v1/projects?organizationId=${organizationId}`, undefined, authHeader],
      ['POST', '/v1/projects', { organizationId, name: 'Outage project' }, authHeader],
      ['DELETE', `/v1/projects/${projectId}`, undefined, authHeader],
      ['GET', `/v1/projects/${projectId}/environments`, undefined, authHeader],
      ['POST', `/v1/projects/${projectId}/environments`, { environment: 'STAGING' }, authHeader],
      ['GET', `/v1/projects/${projectId}/api-keys`, undefined, authHeader],
      ['POST', `/v1/projects/${projectId}/api-keys`, { name: 'Outage key' }, authHeader],
      ['DELETE', `/v1/projects/${projectId}/api-keys/${apiKeyId}`, undefined, authHeader],
      ['GET', `/v1/organizations/${organizationId}/audit-events`, undefined, authHeader]
    ];

    for (const [index, [method, path, body, authorization]] of requests.entries()) {
      const code = ['08006', 'ECONNREFUSED', '57P03', '53300'][index % 4];
      const databaseError = Object.assign(new Error('private database diagnostic'), { code });
      const pool = {
        connect: async () => { throw databaseError; },
        query: async (query) => {
          if (query.includes('FROM auth_sessions s')) {
            return {
              rows: [{
                id: userId,
                email: 'outage@example.test',
                email_verified_at: null
              }]
            };
          }
          if (query.includes('FROM organization_memberships m')) return { rows: [] };
          throw databaseError;
        }
      };
      const databaseServer = createApiServer({ pool });
      await new Promise((resolve, reject) => {
        databaseServer.once('error', reject);
        databaseServer.listen(0, '127.0.0.1', resolve);
      });
      try {
        const response = await fetch(
          `http://127.0.0.1:${databaseServer.address().port}${path}`,
          {
            method,
            headers: {
              ...(authorization ? { authorization } : {}),
              ...(body ? { 'content-type': 'application/json' } : {})
            },
            ...(body ? { body: JSON.stringify(body) } : {})
          }
        );
        assert.equal(response.status, 503, `${method} ${path} should report unavailability`);
        assert.deepEqual(
          await response.json(),
          { error: 'authentication_unavailable' },
          `${method} ${path} must not expose database diagnostics`
        );
      } finally {
        await new Promise((resolve, reject) => {
          databaseServer.close((error) => error ? reject(error) : resolve());
        });
      }
    }
  });

  it('does not classify a PostgreSQL constraint violation as database unavailability', async () => {
    const duplicateError = Object.assign(new Error('private constraint diagnostic'), {
      code: '23505'
    });

    const databaseServer = createApiServer({
      pool: { connect: async () => { throw duplicateError; } }
    });
    await new Promise((resolve, reject) => {
      databaseServer.once('error', reject);
      databaseServer.listen(0, '127.0.0.1', resolve);
    });
    try {
      const response = await fetch(
        `http://127.0.0.1:${databaseServer.address().port}/v1/auth/sessions`,
        { headers: { authorization: 'Bear' + 'er ' + 'a'.repeat(43) } }
      );
      assert.equal(response.status, 500);
      assert.deepEqual(await response.json(), { error: 'internal_error' });
    } finally {
      await new Promise((resolve, reject) => {
        databaseServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('classifies only the specific uncoded dropped-connection error as unavailable', async () => {
    for (const [error, status] of [
      [new Error('Connection terminated unexpectedly'), 503],
      [new Error('another unexpected error'), 500],
      [Object.assign(new Error('Connection terminated unexpectedly'), { code: '23505' }), 500]
    ]) {
      const databaseServer = createApiServer({
        pool: { connect: async () => { throw error; } }
      });
      await new Promise((resolve) => databaseServer.listen(0, '127.0.0.1', resolve));
      try {
        const response = await fetch(
          `http://127.0.0.1:${databaseServer.address().port}/v1/auth/sessions`,
          { headers: { authorization: 'Bear' + 'er ' + 'a'.repeat(43) } }
        );
        assert.equal(response.status, status);
        assert.deepEqual(await response.json(), {
          error: status === 503 ? 'authentication_unavailable' : 'internal_error'
        });
      } finally {
        await new Promise((resolve, reject) => {
          databaseServer.close((error) => error ? reject(error) : resolve());
        });
      }
    }
  });

  it('rejects gateway keys without the required invocation scope', async () => {
    const scopeServer = createApiServer({
      pool: {
        connect: async () => ({
          query: async () => ({ rows: [{ retryAfterSeconds: 0 }] }),
          release() {}
        }),
        query: async () => ({ rows: [{ keyId: 'key-id', scopes: [] }] })
      }
    });
    await new Promise((resolve, reject) => {
      scopeServer.once('error', reject);
      scopeServer.listen(0, '127.0.0.1', resolve);
    });
    try {
      const response = await fetch(`http://127.0.0.1:${scopeServer.address().port}/v1/gateway/invoke`, {
        method: 'POST',
        headers: {
          authorization: 'Bear' + 'er gods_' + 'a'.repeat(43),
          'content-type': 'application/json'
        },
        body: '{}'
      });
      assert.equal(response.status, 403);
      assert.deepEqual(await response.json(), { error: 'insufficient_scope' });
    } finally {
      await new Promise((resolve, reject) => {
        scopeServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('does not simulate authentication when no database is configured', async () => {
    const response = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'unavailable@example.test',
        password: 'a sufficiently long password',
        organizationName: 'Unavailable'
      })
    });

    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'authentication_unavailable' });
  });
});
