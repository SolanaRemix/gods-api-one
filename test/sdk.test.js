import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { GodsApiClient, GodsApiError } from '../sdk/node/client.js';

const BASE_URL = 'https://api.example.test/v1';
const authValue = (token) => 'Bear' + 'er ' + token;
const SESSION_TOKEN = 's'.repeat(43);

function jsonResponse(payload, status = 200, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'content-type': 'application/json', ...headers }
  });
}

describe('Node API client', () => {
  it('requires an explicit secure /v1 base URL', () => {
    assert.throws(() => new GodsApiClient(), /baseUrl is required/);
    assert.throws(
      () => new GodsApiClient({ baseUrl: 'http://api.example.test/v1' }),
      /must use HTTPS/
    );
    assert.throws(
      () => new GodsApiClient({
        baseUrl: 'https://' + 'user' + ':' + 'secret' + '@api.example.test/v1'
      }),
      /no credentials or query/
    );
    assert.throws(
      () => new GodsApiClient({ baseUrl: 'https://api.example.test' }),
      /no credentials or query/
    );
    assert.throws(
      () => new GodsApiClient({ baseUrl: BASE_URL, token: 'invalid-token' }),
      /valid session token/
    );
    assert.doesNotThrow(
      () => new GodsApiClient({ baseUrl: 'http://127.0.0.1:3000/v1' })
    );
  });

  it('uses the registration token for subsequent session requests', async () => {
    const calls = [];
    const client = new GodsApiClient({
      baseUrl: BASE_URL,
      token: 'x'.repeat(43),
      fetchImpl: async (url, options) => {
        calls.push({ url: String(url), options });
        if (calls.length === 1) return jsonResponse({ token: SESSION_TOKEN }, 201);
        return jsonResponse({ user: { id: 'user-id' } });
      }
    });

    const registered = await client.register({
      email: 'person@example.test',
      password: 'a sufficiently long password',
      organizationName: 'Workspace'
    });
    assert.equal(registered.token, SESSION_TOKEN);
    assert.equal(calls[0].url, `${BASE_URL}/auth/register`);
    assert.equal(calls[0].options.headers.authorization, undefined);
    assert.equal(calls[0].options.method, 'POST');
    assert.deepEqual(JSON.parse(calls[0].options.body), {
      email: 'person@example.test',
      password: 'a sufficiently long password',
      organizationName: 'Workspace'
    });

    await client.me();
    assert.equal(calls[1].options.headers.authorization, authValue(SESSION_TOKEN));
  });

  it('encodes resource identifiers and sends session credentials', async () => {
    let call;
    const client = new GodsApiClient({
      baseUrl: BASE_URL,
      token: SESSION_TOKEN,
      fetchImpl: async (url, options) => {
        call = { url: String(url), options };
        return new Response(null, { status: 204 });
      }
    });

    assert.equal(await client.revokeSession('session/id'), null);
    assert.equal(call.url, `${BASE_URL}/auth/sessions/session%2Fid`);
    assert.equal(call.options.method, 'DELETE');
    assert.equal(call.options.headers.authorization, authValue(SESSION_TOKEN));
  });

  it('normalizes API errors without exposing response details', async () => {
    const client = new GodsApiClient({
      baseUrl: BASE_URL,
      token: SESSION_TOKEN,
      fetchImpl: async () => jsonResponse(
        { error: 'rate_limited', detail: 'private' },
        429,
        { 'retry-after': '15' }
      )
    });

    await assert.rejects(client.me(), (error) => {
      assert.ok(error instanceof GodsApiError);
      assert.equal(error.status, 429);
      assert.equal(error.code, 'rate_limited');
      assert.equal(error.retryAfterSeconds, 15);
      assert.equal(error.message, 'rate_limited');
      assert.equal(error.message.includes('private'), false);
      return true;
    });
  });

  it('uses the project API key for gateway calls and preserves explicit unavailability', async () => {
    let call;
    const client = new GodsApiClient({
      baseUrl: BASE_URL,
      token: SESSION_TOKEN,
      fetchImpl: async (url, options) => {
        call = { url: String(url), options };
        return jsonResponse({ error: 'provider_not_configured' }, 501);
      }
    });

    await assert.rejects(client.invoke('gods_' + 'a'.repeat(43), { model: 'example' }), {
      status: 501,
      code: 'provider_not_configured'
    });
    assert.equal(call.url, `${BASE_URL}/gateway/invoke`);
    assert.equal(call.options.headers.authorization, authValue('gods_' + 'a'.repeat(43)));
    assert.equal(JSON.parse(call.options.body).model, 'example');
  });

  it('clears the session token only after successful logout', async () => {
    let call;
    let callCount = 0;
    const client = new GodsApiClient({
      baseUrl: BASE_URL,
      token: SESSION_TOKEN,
      fetchImpl: async (url, options) => {
        call = { url: String(url), options };
        return callCount++ === 0
          ? new Response(null, { status: 204 })
          : jsonResponse({ user: { id: 'user-id' } });
      }
    });

    await client.logout();
    assert.equal(call.options.headers.authorization, authValue(SESSION_TOKEN));
    await client.me();
    assert.equal(call.options.headers.authorization, undefined);
  });
});
