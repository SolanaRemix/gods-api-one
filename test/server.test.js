import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { createApiServer } from '../src/server.js';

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

  it('returns 404 for paths that are not implemented', async () => {
    const response = await fetch(`${baseUrl}/v1/providers`);

    assert.equal(response.status, 404);
    assert.deepEqual(await response.json(), { error: 'not_found' });
  });

  it('rejects methods other than GET on the health path', async () => {
    const response = await fetch(`${baseUrl}/v1/health`, { method: 'POST' });

    assert.equal(response.status, 405);
    assert.equal(response.headers.get('allow'), 'GET');
    assert.deepEqual(await response.json(), { error: 'method_not_allowed' });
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
