import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import { Pool } from 'pg';
import { verifyProjectApiKey } from '../src/api-keys.js';
import { migrate } from '../src/migrations.js';
import { createApiServer } from '../src/server.js';

const databaseUrl = process.env.TEST_DATABASE_URL;

describe('authentication API', { skip: !databaseUrl }, () => {
  let pool;
  let server;
  let baseUrl;

  before(async () => {
    pool = new Pool({ connectionString: databaseUrl, max: 4 });
    await migrate(pool);
    server = createApiServer({ pool });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  beforeEach(async () => {
    await pool.query('DELETE FROM auth_login_throttles');
    await pool.query('DELETE FROM gateway_invocation_rate_limits');
    await pool.query('DELETE FROM api_request_rate_limits');
  });

  after(async () => {
    if (server?.listening) {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
    }
    await pool?.end();
  });

  it('recovers readiness after an exhausted PostgreSQL pool releases its client', async () => {
    const limitedPool = new Pool({ connectionString: databaseUrl, max: 1 });
    const client = await limitedPool.connect();
    const readinessServer = createApiServer({ pool: limitedPool });
    await new Promise((resolve) => readinessServer.listen(0, '127.0.0.1', resolve));
    let released = false;
    try {
      const url = `http://127.0.0.1:${readinessServer.address().port}/v1/ready`;
      const start = Date.now();
      assert.equal((await fetch(url)).status, 503);
      assert.ok(Date.now() - start < 3000);
      assert.equal(limitedPool.waitingCount, 1);
      client.release();
      released = true;
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(limitedPool.waitingCount, 0);
      assert.equal((await fetch(url)).status, 200);
    } finally {
      if (!released) client.release();
      await new Promise((resolve, reject) => {
        readinessServer.close((error) => error ? reject(error) : resolve());
      });
      await limitedPool.end();
    }
  });

  it('registers a user, creates an owner organization, and stores only a session hash', async () => {
    const readiness = await fetch(`${baseUrl}/v1/ready`);
    assert.equal(readiness.status, 200);
    assert.deepEqual(await readiness.json(), { status: 'ready' });

    const email = `auth-${randomUUID()}@example.test`;
    const response = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: ` ${email.toUpperCase()} `,
        password: 'a long test password',
        organizationName: 'Example Workspace'
      })
    });

    assert.equal(response.status, 201);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const payload = await response.json();
    assert.equal(payload.user.email, email);
    assert.equal(payload.user.emailVerified, false);
    assert.equal(payload.user.organizations.length, 1);
    assert.equal(payload.user.organizations[0].role, 'OWNER');
    assert.equal(payload.user.organizations[0].name, 'Example Workspace');
    assert.equal(payload.token.length, 43);
    assert.equal(typeof payload.expiresAt, 'string');
    assert.equal('password_hash' in payload.user, false);

    const stored = await pool.query(
      'SELECT id, token_hash FROM auth_sessions WHERE user_id = $1',
      [payload.user.id]
    );
    assert.equal(stored.rows.length, 1);
    assert.deepEqual(
      stored.rows[0].token_hash,
      createHash('sha256').update(payload.token).digest()
    );

    const currentUser = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { authorization: 'Bear' + 'er ' + payload.token }
    });
    assert.equal(currentUser.status, 200);
    assert.deepEqual((await currentUser.json()).user, payload.user);

    const logout = await fetch(`${baseUrl}/v1/auth/logout`, {
      method: 'POST',
      headers: { authorization: 'Bear' + 'er ' + payload.token }
    });
    assert.equal(logout.status, 204);
    const revokedSession = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { authorization: 'Bear' + 'er ' + payload.token }
    });
    assert.equal(revokedSession.status, 401);
    const logoutAudit = await pool.query(
      `SELECT action, resource_type, resource_id
       FROM audit_events
       WHERE organization_id = $1 AND action = 'auth.logout'`,
      [payload.user.organizations[0].id]
    );
    assert.deepEqual(logoutAudit.rows, [{
      action: 'auth.logout',
      resource_type: 'session',
      resource_id: stored.rows[0].id
    }]);
  });

  it('authenticates case-insensitive email and returns generic credential errors', async () => {
    const email = `login-${randomUUID()}@example.test`;
    const registration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email,
        password: 'another long password',
        organizationName: 'Login Workspace'
      })
    });
    assert.equal(registration.status, 201);

    const login = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: email.toUpperCase(), password: 'another long password' })
    });
    assert.equal(login.status, 200);
    assert.equal((await login.json()).user.email, email);

    const invalid = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password: 'wrong password long' })
    });
    assert.equal(invalid.status, 401);
    assert.deepEqual(await invalid.json(), { error: 'invalid_credentials' });

    const unknown = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: `missing-${randomUUID()}@example.test`, password: 'wrong password long' })
    });
    assert.equal(unknown.status, 401);
    assert.deepEqual(await unknown.json(), { error: 'invalid_credentials' });
  });

  it('lists and revokes only the user’s active sessions and audits revocations', async () => {
    const email = `sessions-${randomUUID()}@example.test`;
    const registration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email,
        password: 'a sufficiently long password',
        organizationName: 'Session Workspace'
      })
    });
    const owner = await registration.json();
    const auth = { authorization: 'Bear' + 'er ' + owner.token };
    const secondLogin = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password: 'a sufficiently long password' })
    });
    const second = await secondLogin.json();
    const outsiderRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `session-outsider-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Other Session Workspace'
      })
    });
    const outsider = await outsiderRegistration.json();
    const outsiderAuth = { authorization: 'Bear' + 'er ' + outsider.token };

    const listSessions = (headers = auth) => fetch(`${baseUrl}/v1/auth/sessions`, { headers });
    const listed = await listSessions();
    assert.equal(listed.status, 200);
    const { sessions } = await listed.json();
    assert.equal(sessions.length, 2);
    assert.equal(sessions.filter(({ current }) => current).length, 1);
    assert.ok(sessions.every(({ id, createdAt, expiresAt }) =>
      typeof id === 'string' && typeof createdAt === 'string' && typeof expiresAt === 'string'
    ));
    assert.ok(sessions.every((session) => !('token' in session) && !('token_hash' in session)));
    const currentSession = sessions.find(({ current }) => current);
    const otherSession = sessions.find(({ current }) => !current);

    const outsiderList = await listSessions(outsiderAuth);
    assert.equal(outsiderList.status, 200);
    const outsiderSessions = (await outsiderList.json()).sessions;
    assert.equal(outsiderSessions.length, 1);
    assert.equal(outsiderSessions[0].current, true);

    const crossAccountRevoke = await fetch(
      `${baseUrl}/v1/auth/sessions/${otherSession.id}`,
      { method: 'DELETE', headers: outsiderAuth }
    );
    assert.equal(crossAccountRevoke.status, 404);
    assert.deepEqual(await crossAccountRevoke.json(), { error: 'not_found' });

    const revokeOther = await fetch(`${baseUrl}/v1/auth/sessions/${otherSession.id}`, {
      method: 'DELETE',
      headers: auth
    });
    assert.equal(revokeOther.status, 204);
    const revokedSessionAuth = { authorization: 'Bear' + 'er ' + second.token };
    const revokedSessionMe = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: revokedSessionAuth
    });
    assert.equal(revokedSessionMe.status, 401);
    const staleRevoke = await fetch(`${baseUrl}/v1/auth/sessions/${otherSession.id}`, {
      method: 'DELETE',
      headers: auth
    });
    assert.equal(staleRevoke.status, 404);

    const audit = await pool.query(
      `SELECT action, resource_type, resource_id
       FROM audit_events
       WHERE organization_id = $1 AND action = 'auth.session.revoke'`,
      [owner.user.organizations[0].id]
    );
    assert.deepEqual(audit.rows, [{
      action: 'auth.session.revoke',
      resource_type: 'session',
      resource_id: otherSession.id
    }]);

    const thirdLogin = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password: 'a sufficiently long password' })
    });
    const third = await thirdLogin.json();
    const withThird = await listSessions();
    const thirdSession = (await withThird.json()).sessions.find(({ current }) => !current);
    await pool.query(
      `UPDATE auth_sessions
       SET created_at = now() - interval '1 hour',
           expires_at = now() - interval '1 second'
       WHERE id = $1`,
      [thirdSession.id]
    );
    const excludesExpired = await listSessions();
    assert.equal(excludesExpired.status, 200);
    const unexpiredSessions = (await excludesExpired.json()).sessions;
    assert.equal(unexpiredSessions.length, 1);
    assert.equal(unexpiredSessions[0].id, currentSession.id);
    assert.equal(unexpiredSessions.some(({ id }) => id === thirdSession.id), false);
    assert.equal((await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { authorization: 'Bear' + 'er ' + third.token }
    })).status, 401);

    const selfRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `session-self-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Self Session Workspace'
      })
    });
    const self = await selfRegistration.json();
    const selfSessions = await fetch(`${baseUrl}/v1/auth/sessions`, {
      headers: { authorization: 'Bear' + 'er ' + self.token }
    });
    const selfSessionId = (await selfSessions.json()).sessions[0].id;
    const revokeCurrent = await fetch(`${baseUrl}/v1/auth/sessions/${selfSessionId}`, {
      method: 'DELETE',
      headers: { authorization: 'Bear' + 'er ' + self.token }
    });
    assert.equal(revokeCurrent.status, 204);
    const currentAfterRevoke = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { authorization: 'Bear' + 'er ' + self.token }
    });
    assert.equal(currentAfterRevoke.status, 401);
  });

  it('changes the authenticated password, preserves its session, revokes others, and audits it', async () => {
    const email = `password-change-${randomUUID()}@example.test`;
    const registration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email,
        password: 'a sufficiently long password',
        organizationName: 'Password Workspace'
      })
    });
    const registered = await registration.json();
    const secondLogin = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password: 'a sufficiently long password' })
    });
    const secondSession = await secondLogin.json();

    const change = (currentPassword, newPassword) => fetch(
      `${baseUrl}/v1/auth/change-password`,
      {
        method: 'POST',
        headers: {
          authorization: 'Bear' + 'er ' + registered.token,
          'content-type': 'application/json'
        },
        body: JSON.stringify({ currentPassword, newPassword })
      }
    );

    const incorrectCurrentPassword = await change(
      'an incorrect current password',
      'a newly selected long password'
    );
    assert.equal(incorrectCurrentPassword.status, 401);
    assert.deepEqual(await incorrectCurrentPassword.json(), { error: 'invalid_credentials' });

    const changed = await change(
      'a sufficiently long password',
      'a newly selected long password'
    );
    assert.equal(changed.status, 204);
    assert.equal(changed.headers.get('cache-control'), 'no-store');

    const currentSession = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { authorization: 'Bear' + 'er ' + registered.token }
    });
    assert.equal(currentSession.status, 200);
    const revokedSession = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { authorization: 'Bear' + 'er ' + secondSession.token }
    });
    assert.equal(revokedSession.status, 401);

    const oldPasswordLogin = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password: 'a sufficiently long password' })
    });
    assert.equal(oldPasswordLogin.status, 401);
    const newPasswordLogin = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password: 'a newly selected long password' })
    });
    assert.equal(newPasswordLogin.status, 200);

    const audit = await pool.query(
      `SELECT action, resource_id FROM audit_events
       WHERE organization_id = $1 AND action = 'auth.password.change'`,
      [registered.user.organizations[0].id]
    );
    assert.deepEqual(audit.rows, [{
      action: 'auth.password.change',
      resource_id: registered.user.id
    }]);

    const concurrentSessions = await Promise.all(
      [0, 1].map(async () => {
        const response = await fetch(`${baseUrl}/v1/auth/login`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ email, password: 'a newly selected long password' })
        });
        assert.equal(response.status, 200);
        return (await response.json()).token;
      })
    );
    const concurrentChanges = await Promise.all(
      concurrentSessions.map((token, index) => fetch(
        `${baseUrl}/v1/auth/change-password`,
        {
          method: 'POST',
          headers: {
            authorization: 'Bear' + 'er ' + token,
            'content-type': 'application/json'
          },
          body: JSON.stringify({
            currentPassword: 'a newly selected long password',
            newPassword: `concurrent password option ${index}`
          })
        }
      ))
    );
    assert.deepEqual(
      concurrentChanges.map(({ status }) => status).sort(),
      [204, 401]
    );
    const auditCount = await pool.query(
      `SELECT count(*) FROM audit_events
       WHERE organization_id = $1 AND action = 'auth.password.change'`,
      [registered.user.organizations[0].id]
    );
    assert.equal(auditCount.rows[0].count, '2');
  });

  it('throttles repeated login attempts and resets the account/source window after success', async () => {
    const email = `throttle-${randomUUID()}@example.test`;
    const registration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email,
        password: 'a sufficiently long password',
        organizationName: 'Throttle Workspace'
      })
    });
    assert.equal(registration.status, 201);

    const attempt = (password) => fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password })
    });

    for (let index = 0; index < 4; index += 1) {
      assert.equal((await attempt('incorrect long password')).status, 401);
    }
    assert.equal((await attempt('a sufficiently long password')).status, 200);

    for (let index = 0; index < 5; index += 1) {
      assert.equal((await attempt('incorrect long password')).status, 401);
    }
    const limited = await attempt('incorrect long password');
    assert.equal(limited.status, 429);
    assert.deepEqual(await limited.json(), { error: 'rate_limited' });
    assert.ok(Number(limited.headers.get('retry-after')) > 0);

    const bucketHash = createHash('sha256')
      .update(`source-email:127.0.0.1\0${email}`)
      .digest();
    await pool.query(
      `UPDATE auth_login_throttles
       SET window_started_at = now() - interval '16 minutes',
           expires_at = now() - interval '1 second',
           blocked_until = NULL
       WHERE bucket_hash = $1`,
      [bucketHash]
    );
    assert.equal((await attempt('incorrect long password')).status, 401);
    const { rows } = await pool.query(
      'SELECT attempts FROM auth_login_throttles WHERE bucket_hash = $1',
      [bucketHash]
    );
    assert.equal(rows[0].attempts, 1);

    const sourceHash = createHash('sha256').update('source:127.0.0.1').digest();
    await pool.query(
      `INSERT INTO auth_login_throttles
         (bucket_hash, attempts, window_started_at, expires_at)
       VALUES ($1, 119, now(), now() + interval '15 minutes')
       ON CONFLICT (bucket_hash) DO UPDATE
       SET attempts = 119, window_started_at = now(),
           expires_at = now() + interval '15 minutes', blocked_until = NULL`,
      [sourceHash]
    );
    const unknownEmail = `ip-throttle-${randomUUID()}@example.test`;
    const firstAtLimit = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: unknownEmail, password: 'incorrect long password' })
    });
    assert.equal(firstAtLimit.status, 401);
    const sourceLimited = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: unknownEmail, password: 'incorrect long password' })
    });
    assert.equal(sourceLimited.status, 429);
    await pool.query('DELETE FROM auth_login_throttles WHERE bucket_hash = $1', [sourceHash]);
  });

  it('validates input, request size, content type, and bearer-token format', async () => {
    const invalid = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'not-an-email', password: 'short', organizationName: 'X' })
    });
    assert.equal(invalid.status, 400);
    assert.deepEqual(await invalid.json(), { error: 'invalid_request' });

    const wrongType = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: '{}'
    });
    assert.equal(wrongType.status, 415);

    const oversized = await fetch(`${baseUrl}/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ padding: 'x'.repeat(17 * 1024) })
    });
    assert.equal(oversized.status, 413);

    const malformedToken = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { authorization: 'Bear' + 'er invalid' }
    });
    assert.equal(malformedToken.status, 401);
  });

  it('rejects duplicate registrations without exposing database errors', async () => {
    const email = `duplicate-${randomUUID()}@example.test`;
    const body = JSON.stringify({
      email,
      password: 'a sufficiently long password',
      organizationName: 'Unique Workspace'
    });
    const first = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body
    });
    assert.equal(first.status, 201);

    const duplicate = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body
    });
    assert.equal(duplicate.status, 409);
    assert.deepEqual(await duplicate.json(), { error: 'email_already_registered' });
  });

  it('throttles registration by trusted client address before creating accounts', async () => {
    const registrationServer = createApiServer({
      pool,
      trustedProxyAddresses: ['127.0.0.1']
    });
    await new Promise((resolve, reject) => {
      registrationServer.once('error', reject);
      registrationServer.listen(0, '127.0.0.1', resolve);
    });
    const registrationUrl = `http://127.0.0.1:${registrationServer.address().port}/v1/auth/register`;
    const clientAddress = '198.51.100.55';
    const bucketHash = createHash('sha256')
      .update(`registration:${clientAddress}`)
      .digest();

    try {
      await pool.query(
        `INSERT INTO auth_login_throttles
           (bucket_hash, attempts, window_started_at, expires_at)
         VALUES ($1, 19, now(), now() + interval '15 minutes')
         ON CONFLICT (bucket_hash) DO UPDATE
         SET attempts = 19, window_started_at = now(),
             expires_at = now() + interval '15 minutes', blocked_until = NULL`,
        [bucketHash]
      );
      const attempt = (email, address = clientAddress) => fetch(registrationUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-proto': 'https',
          'x-forwarded-for': address
        },
        body: JSON.stringify({
          email,
          password: 'a sufficiently long password',
          organizationName: 'Registration throttle'
        })
      });

      const tenthAttempt = await attempt(`registration-limit-${randomUUID()}@example.test`);
      assert.equal(tenthAttempt.status, 201);
      const blocked = await attempt(`registration-blocked-${randomUUID()}@example.test`);
      assert.equal(blocked.status, 429);
      assert.deepEqual(await blocked.json(), { error: 'rate_limited' });
      assert.ok(Number(blocked.headers.get('retry-after')) > 0);

      const separateAddress = await attempt(
        `registration-separate-${randomUUID()}@example.test`,
        '198.51.100.56'
      );
      assert.equal(separateAddress.status, 201);

      await pool.query(
        `UPDATE auth_login_throttles
         SET window_started_at = now() - interval '16 minutes',
             expires_at = now() - interval '1 second',
             blocked_until = NULL
         WHERE bucket_hash = $1`,
        [bucketHash]
      );
      const afterExpiry = await attempt(`registration-expiry-${randomUUID()}@example.test`);
      assert.equal(afterExpiry.status, 201);
    } finally {
      await new Promise((resolve, reject) => {
        registrationServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('authorizes project operations by membership and role and audits creation', async () => {
    const ownerRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `project-owner-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Project Owner'
      })
    });
    const owner = await ownerRegistration.json();
    const ownerOrganization = owner.user.organizations[0];
    const ownerAuth = { authorization: 'Bear' + 'er ' + owner.token };

    const create = await fetch(`${baseUrl}/v1/projects`, {
      method: 'POST',
      headers: { ...ownerAuth, 'content-type': 'application/json' },
      body: JSON.stringify({
        organizationId: ownerOrganization.id,
        name: 'Production app'
      })
    });
    assert.equal(create.status, 201);
    const { project } = await create.json();
    assert.equal(project.organizationId, ownerOrganization.id);

    const environment = await pool.query(
      'SELECT environment FROM project_environments WHERE project_id = $1',
      [project.id]
    );
    assert.deepEqual(environment.rows.map(({ environment: value }) => value), ['DEVELOPMENT']);
    const audit = await pool.query(
      `SELECT action, resource_type, resource_id, request_id
       FROM audit_events WHERE resource_id = $1`,
      [project.id]
    );
    assert.equal(audit.rows.length, 1);
    assert.equal(audit.rows[0].action, 'project.create');
    assert.equal(audit.rows[0].resource_type, 'project');
    assert.ok(audit.rows[0].request_id);

    const list = await fetch(
      `${baseUrl}/v1/projects?organizationId=${ownerOrganization.id}`,
      { headers: ownerAuth }
    );
    assert.equal(list.status, 200);
    assert.equal((await list.json()).projects.length, 1);

    const viewerRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `project-viewer-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Viewer Workspace'
      })
    });
    const viewer = await viewerRegistration.json();
    await pool.query(
      `INSERT INTO organization_memberships (organization_id, user_id, role)
       VALUES ($1, $2, 'VIEWER')`,
      [ownerOrganization.id, viewer.user.id]
    );
    const viewerAuth = { authorization: 'Bear' + 'er ' + viewer.token };

    const viewerList = await fetch(
      `${baseUrl}/v1/projects?organizationId=${ownerOrganization.id}`,
      { headers: viewerAuth }
    );
    assert.equal(viewerList.status, 200);
    assert.equal((await viewerList.json()).projects.length, 1);

    const viewerCreate = await fetch(`${baseUrl}/v1/projects`, {
      method: 'POST',
      headers: { ...viewerAuth, 'content-type': 'application/json' },
      body: JSON.stringify({
        organizationId: ownerOrganization.id,
        name: 'Not allowed'
      })
    });
    assert.equal(viewerCreate.status, 403);
    assert.deepEqual(await viewerCreate.json(), { error: 'forbidden' });

    await pool.query(
      'DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2',
      [ownerOrganization.id, viewer.user.id]
    );
    const crossTenantList = await fetch(
      `${baseUrl}/v1/projects?organizationId=${ownerOrganization.id}`,
      { headers: viewerAuth }
    );
    assert.equal(crossTenantList.status, 404);
    assert.deepEqual(await crossTenantList.json(), { error: 'not_found' });
  });

  it('deletes projects for owners and admins while preserving audit and cascading project data', async () => {
    const ownerRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `project-delete-owner-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Project Delete Owner'
      })
    });
    const owner = await ownerRegistration.json();
    const organizationId = owner.user.organizations[0].id;
    const ownerAuth = { authorization: 'Bear' + 'er ' + owner.token };
    const projectResponse = await fetch(`${baseUrl}/v1/projects`, {
      method: 'POST',
      headers: { ...ownerAuth, 'content-type': 'application/json' },
      body: JSON.stringify({ organizationId, name: 'Delete me' })
    });
    const { project } = await projectResponse.json();
    const wrongMethod = await fetch(`${baseUrl}/v1/projects/${project.id}`, {
      method: 'GET',
      headers: ownerAuth
    });
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.get('allow'), 'DELETE');

    const keyResponse = await fetch(`${baseUrl}/v1/projects/${project.id}/api-keys`, {
      method: 'POST',
      headers: { ...ownerAuth, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Delete cascade key' })
    });
    assert.equal(keyResponse.status, 201);
    const key = (await keyResponse.json()).apiKey;

    const viewerRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `project-delete-viewer-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Project Delete Viewer'
      })
    });
    const viewer = await viewerRegistration.json();
    await pool.query(
      `INSERT INTO organization_memberships (organization_id, user_id, role)
       VALUES ($1, $2, 'VIEWER')`,
      [organizationId, viewer.user.id]
    );
    const viewerAuth = { authorization: 'Bear' + 'er ' + viewer.token };
    const forbidden = await fetch(`${baseUrl}/v1/projects/${project.id}`, {
      method: 'DELETE',
      headers: viewerAuth
    });
    assert.equal(forbidden.status, 403);
    assert.deepEqual(await forbidden.json(), { error: 'forbidden' });

    const outsiderRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `project-delete-outsider-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Project Delete Outsider'
      })
    });
    const outsider = await outsiderRegistration.json();
    const notFound = await fetch(`${baseUrl}/v1/projects/${project.id}`, {
      method: 'DELETE',
      headers: { authorization: 'Bear' + 'er ' + outsider.token }
    });
    assert.equal(notFound.status, 404);
    assert.deepEqual(await notFound.json(), { error: 'not_found' });

    await pool.query(
      `UPDATE organization_memberships SET role = 'ADMIN'
       WHERE organization_id = $1 AND user_id = $2`,
      [organizationId, viewer.user.id]
    );
    const adminDelete = await fetch(`${baseUrl}/v1/projects/${project.id}`, {
      method: 'DELETE',
      headers: viewerAuth
    });
    assert.equal(adminDelete.status, 204);
    const repeatDelete = await fetch(`${baseUrl}/v1/projects/${project.id}`, {
      method: 'DELETE',
      headers: ownerAuth
    });
    assert.equal(repeatDelete.status, 404);
    assert.deepEqual(await repeatDelete.json(), { error: 'not_found' });

    const persisted = await pool.query(
      `SELECT
         (SELECT count(*) FROM projects WHERE id = $1) AS projects,
         (SELECT count(*) FROM project_environments WHERE project_id = $1) AS environments,
         (SELECT count(*) FROM project_api_keys WHERE id = $2) AS api_keys,
         (SELECT count(*) FROM audit_events
          WHERE organization_id = $3 AND action = 'project.delete'
            AND resource_id = $1::text) AS deletion_events`,
      [project.id, key.id, organizationId]
    );
    assert.equal(persisted.rows[0].projects, '0');
    assert.equal(persisted.rows[0].environments, '0');
    assert.equal(persisted.rows[0].api_keys, '0');
    assert.equal(persisted.rows[0].deletion_events, '1');
  });

  it('issues one-time project keys, lists metadata, and revokes keys with audit evidence', async () => {
    const registration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `api-key-owner-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'API Key Workspace'
      })
    });
    const owner = await registration.json();
    const organizationId = owner.user.organizations[0].id;
    const auth = { authorization: 'Bear' + 'er ' + owner.token };
    const projectResponse = await fetch(`${baseUrl}/v1/projects`, {
      method: 'POST',
      headers: { ...auth, 'content-type': 'application/json' },
      body: JSON.stringify({ organizationId, name: 'Keyed project' })
    });
    const { project } = await projectResponse.json();
    const staging = await fetch(`${baseUrl}/v1/projects/${project.id}/environments`, {
      method: 'POST',
      headers: { ...auth, 'content-type': 'application/json' },
      body: JSON.stringify({ environment: 'STAGING' })
    });
    assert.equal(staging.status, 201);

    const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
    const issued = await fetch(`${baseUrl}/v1/projects/${project.id}/api-keys`, {
      method: 'POST',
      headers: { ...auth, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Staging key', environment: 'STAGING', expiresAt })
    });
    assert.equal(issued.status, 201);
    const { apiKey } = await issued.json();
    assert.match(apiKey.token, /^gods_[A-Za-z0-9_-]{43}$/);
    assert.equal(apiKey.environment, 'STAGING');
    assert.equal(apiKey.name, 'Staging key');
    assert.deepEqual(apiKey.scopes, ['gateway:invoke']);
    assert.equal(typeof apiKey.id, 'string');

    const stored = await pool.query(
      'SELECT token_hash, token_prefix FROM project_api_keys WHERE id = $1',
      [apiKey.id]
    );
    assert.equal(stored.rows.length, 1);
    assert.deepEqual(
      stored.rows[0].token_hash,
      createHash('sha256').update(apiKey.token).digest()
    );
    assert.equal(stored.rows[0].token_prefix, apiKey.token.slice(0, 12));

    const invalidScope = await fetch(`${baseUrl}/v1/projects/${project.id}/api-keys`, {
      method: 'POST',
      headers: { ...auth, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Invalid-scope key', scopes: ['admin:all'] })
    });
    assert.equal(invalidScope.status, 400);
    assert.deepEqual(await invalidScope.json(), { error: 'invalid_request' });

    const listed = await fetch(`${baseUrl}/v1/projects/${project.id}/api-keys`, {
      headers: auth
    });
    assert.equal(listed.status, 200);
    const { apiKeys } = await listed.json();
    assert.equal(apiKeys.length, 1);
    assert.equal(apiKeys[0].id, apiKey.id);
    assert.equal(apiKeys[0].prefix, apiKey.token.slice(0, 12));
    assert.deepEqual(apiKeys[0].scopes, ['gateway:invoke']);
    assert.equal('token' in apiKeys[0], false);
    assert.equal('token_hash' in apiKeys[0], false);

    const apiKeyAuthorization = 'Bear' + 'er ' + apiKey.token;
    const invocation = await fetch(`${baseUrl}/v1/gateway/invoke`, {
      method: 'POST',
      headers: { authorization: apiKeyAuthorization, 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'not-configured', input: 'not forwarded' })
    });
    assert.equal(invocation.status, 501);
    assert.deepEqual(await invocation.json(), { error: 'provider_not_configured' });
    const missingKey = await fetch(`${baseUrl}/v1/gateway/invoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}'
    });
    assert.equal(missingKey.status, 401);
    assert.deepEqual(await missingKey.json(), { error: 'invalid_api_key' });

    const verified = await verifyProjectApiKey(pool, apiKeyAuthorization);
    assert.equal(verified.keyId, apiKey.id);
    assert.equal(verified.projectId, project.id);
    assert.equal(verified.organizationId, organizationId);
    assert.deepEqual(verified.scopes, ['gateway:invoke']);
    const usage = await pool.query(
      'SELECT last_used_at FROM project_api_keys WHERE id = $1',
      [apiKey.id]
    );
    assert.ok(usage.rows[0].last_used_at);

    await assert.rejects(
      pool.query(
        'DELETE FROM project_environments WHERE project_id = $1 AND environment = $2',
        [project.id, 'STAGING']
      ),
      { code: '23503' }
    );

    await pool.query(
      'UPDATE project_api_keys SET expires_at = now() - interval \'1 second\' WHERE id = $1',
      [apiKey.id]
    );
    assert.equal(await verifyProjectApiKey(pool, apiKeyAuthorization), null);
    const expiredInvocation = await fetch(`${baseUrl}/v1/gateway/invoke`, {
      method: 'POST',
      headers: { authorization: apiKeyAuthorization, 'content-type': 'application/json' },
      body: '{}'
    });
    assert.equal(expiredInvocation.status, 401);

    const revoked = await fetch(`${baseUrl}/v1/projects/${project.id}/api-keys/${apiKey.id}`, {
      method: 'DELETE',
      headers: auth
    });
    assert.equal(revoked.status, 204);
    const revokeAudit = await pool.query(
      `SELECT action FROM audit_events
       WHERE resource_type = 'api_key' AND resource_id = $1
       ORDER BY occurred_at`,
      [apiKey.id]
    );
    assert.deepEqual(revokeAudit.rows.map(({ action }) => action), [
      'api_key.create',
      'api_key.revoke'
    ]);
    assert.equal(await verifyProjectApiKey(pool, apiKeyAuthorization), null);
    const revokedInvocation = await fetch(`${baseUrl}/v1/gateway/invoke`, {
      method: 'POST',
      headers: { authorization: apiKeyAuthorization, 'content-type': 'application/json' },
      body: '{}'
    });
    assert.equal(revokedInvocation.status, 401);
  });

  it('rate limits gateway requests by client address and resets the expired window', async () => {
    const bucketHash = createHash('sha256')
      .update('gateway:127.0.0.1')
      .digest();
    await pool.query(
      `INSERT INTO gateway_invocation_rate_limits
         (bucket_hash, attempts, window_started_at, expires_at)
       VALUES ($1, 120, now(), now() + interval '15 minutes')`,
      [bucketHash]
    );

    const request = () => fetch(`${baseUrl}/v1/gateway/invoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}'
    });

    const limited = await request();
    assert.equal(limited.status, 429);
    assert.deepEqual(await limited.json(), { error: 'rate_limited' });
    assert.ok(Number(limited.headers.get('retry-after')) > 0);

    await pool.query(
      `UPDATE gateway_invocation_rate_limits
       SET window_started_at = now() - interval '16 minutes',
           expires_at = now() - interval '1 second',
           blocked_until = NULL
       WHERE bucket_hash = $1`,
      [bucketHash]
    );
    const afterExpiry = await request();
    assert.equal(afterExpiry.status, 401);
    assert.deepEqual(await afterExpiry.json(), { error: 'invalid_api_key' });
  });

  it('shares an API request limit across data routes without counting health checks', async () => {
    const limitedServer = createApiServer({ pool, apiRequestLimit: 1 });
    await new Promise((resolve, reject) => {
      limitedServer.once('error', reject);
      limitedServer.listen(0, '127.0.0.1', resolve);
    });
    const limitedBaseUrl = `http://127.0.0.1:${limitedServer.address().port}`;

    try {
      const health = await fetch(`${limitedBaseUrl}/v1/health`);
      assert.equal(health.status, 200);

      const firstRequest = await fetch(`${limitedBaseUrl}/v1/auth/me`);
      assert.equal(firstRequest.status, 401);

      const blockedRequest = await fetch(`${limitedBaseUrl}/v1/projects`);
      assert.equal(blockedRequest.status, 429);
      assert.deepEqual(await blockedRequest.json(), { error: 'rate_limited' });
      assert.ok(Number(blockedRequest.headers.get('retry-after')) > 0);

      const { rows } = await pool.query(
        'SELECT bucket_hash, attempts FROM api_request_rate_limits'
      );
      assert.equal(rows.length, 1);
      assert.equal(rows[0].bucket_hash.length, 32);
      assert.equal(rows[0].attempts, 2);

      await pool.query(
        `UPDATE api_request_rate_limits
         SET window_started_at = now() - interval '16 minutes',
             expires_at = now() - interval '1 second',
             blocked_until = NULL`
      );
      const afterExpiry = await fetch(`${limitedBaseUrl}/v1/projects`);
      assert.equal(afterExpiry.status, 401);
      const reset = await pool.query(
        'SELECT attempts FROM api_request_rate_limits'
      );
      assert.deepEqual(reset.rows, [{ attempts: 1 }]);
    } finally {
      await new Promise((resolve, reject) => {
        limitedServer.close((error) => error ? reject(error) : resolve());
      });
    }
  });

  it('lists only organization audit events for owners/admins with bounded cursor pagination', async () => {
    const ownerRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `audit-owner-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Audit Workspace'
      })
    });
    const owner = await ownerRegistration.json();
    const organizationId = owner.user.organizations[0].id;
    const ownerAuth = { authorization: 'Bear' + 'er ' + owner.token };

    const otherRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `audit-other-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Other Audit Workspace'
      })
    });
    const other = await otherRegistration.json();
    const otherOrganizationId = other.user.organizations[0].id;

    const viewerRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: `audit-viewer-${randomUUID()}@example.test`,
        password: 'a sufficiently long password',
        organizationName: 'Audit Viewer'
      })
    });
    const viewer = await viewerRegistration.json();
    await pool.query(
      `INSERT INTO organization_memberships (organization_id, user_id, role)
       VALUES ($1, $2, 'VIEWER')`,
      [organizationId, viewer.user.id]
    );
    const viewerAuth = { authorization: 'Bear' + 'er ' + viewer.token };

    for (const [occurredAt, action, targetOrganizationId] of [
      ['2026-12-16T00:00:00.000004Z', 'event.oldest', organizationId],
      ['2026-12-16T00:00:00.000005Z', 'event.middle', organizationId],
      ['2026-12-16T00:00:00.000006Z', 'event.newest', organizationId],
      ['2026-12-16T00:00:00.000007Z', 'event.other_tenant', otherOrganizationId]
    ]) {
      await pool.query(
        `INSERT INTO audit_events
           (organization_id, action, resource_type, resource_id, details, occurred_at)
         VALUES ($1, $2, 'test', $3, '{"safe": true}', $4::timestamptz)`,
        [
          targetOrganizationId,
          action,
          `${action}-resource`,
          occurredAt
        ]
      );
    }

    const firstPageResponse = await fetch(
      `${baseUrl}/v1/organizations/${organizationId}/audit-events?limit=2`,
      { headers: ownerAuth }
    );
    assert.equal(firstPageResponse.status, 200);
    const firstPage = await firstPageResponse.json();
    assert.deepEqual(firstPage.events.map(({ action }) => action), [
      'event.newest',
      'event.middle'
    ]);
    assert.equal(firstPage.events[1].occurredAt, '2026-12-16T00:00:00.000005Z');
    assert.equal('cursorOccurredAt' in firstPage.events[1], false);
    assert.ok(firstPage.nextCursor);
    assert.equal(
      JSON.parse(Buffer.from(firstPage.nextCursor, 'base64url').toString('utf8')).occurredAt,
      '2026-12-16T00:00:00.000005Z'
    );
    assert.equal(firstPage.events.some(({ action }) => action === 'event.other_tenant'), false);

    const secondPageResponse = await fetch(
      `${baseUrl}/v1/organizations/${organizationId}/audit-events?limit=2&cursor=${encodeURIComponent(firstPage.nextCursor)}`,
      { headers: ownerAuth }
    );
    assert.equal(secondPageResponse.status, 200);
    const secondPage = await secondPageResponse.json();
    assert.deepEqual(secondPage.events.map(({ action }) => action), ['event.oldest']);
    assert.equal(secondPage.nextCursor, null);

    const viewerResponse = await fetch(
      `${baseUrl}/v1/organizations/${organizationId}/audit-events`,
      { headers: viewerAuth }
    );
    assert.equal(viewerResponse.status, 403);
    await pool.query(
      `UPDATE organization_memberships SET role = 'ADMIN'
       WHERE organization_id = $1 AND user_id = $2`,
      [organizationId, viewer.user.id]
    );
    const adminResponse = await fetch(
      `${baseUrl}/v1/organizations/${organizationId}/audit-events?limit=1`,
      { headers: viewerAuth }
    );
    assert.equal(adminResponse.status, 200);
    const nonMemberResponse = await fetch(
      `${baseUrl}/v1/organizations/${organizationId}/audit-events`,
      { headers: { authorization: 'Bear' + 'er ' + other.token } }
    );
    assert.equal(nonMemberResponse.status, 404);
    const invalidLimit = await fetch(
      `${baseUrl}/v1/organizations/${organizationId}/audit-events?limit=101`,
      { headers: ownerAuth }
    );
    assert.equal(invalidLimit.status, 400);
    const invalidCursor = await fetch(
      `${baseUrl}/v1/organizations/${organizationId}/audit-events?cursor=not-a-cursor`,
      { headers: ownerAuth }
    );
    assert.equal(invalidCursor.status, 400);
  });

  it('limits environment management to organization owners and admins', async () => {
      const registration = await fetch(`${baseUrl}/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: `environment-owner-${randomUUID()}@example.test`,
          password: 'a sufficiently long password',
          organizationName: 'Environment Workspace'
        })
      });
      const owner = await registration.json();
      const organizationId = owner.user.organizations[0].id;
      const ownerAuth = { authorization: 'Bear' + 'er ' + owner.token };
      const projectResponse = await fetch(`${baseUrl}/v1/projects`, {
        method: 'POST',
        headers: { ...ownerAuth, 'content-type': 'application/json' },
        body: JSON.stringify({ organizationId, name: 'Environment project' })
      });
      const { project } = await projectResponse.json();

      const initial = await fetch(`${baseUrl}/v1/projects/${project.id}/environments`, {
        headers: ownerAuth
      });
      assert.equal(initial.status, 200);
      assert.deepEqual((await initial.json()).environments.map(({ environment }) => environment), [
        'DEVELOPMENT'
      ]);

      const created = await fetch(`${baseUrl}/v1/projects/${project.id}/environments`, {
        method: 'POST',
        headers: { ...ownerAuth, 'content-type': 'application/json' },
        body: JSON.stringify({ environment: 'STAGING' })
      });
      assert.equal(created.status, 201);

      const duplicate = await fetch(`${baseUrl}/v1/projects/${project.id}/environments`, {
        method: 'POST',
        headers: { ...ownerAuth, 'content-type': 'application/json' },
        body: JSON.stringify({ environment: 'STAGING' })
      });
      assert.equal(duplicate.status, 409);

      const viewerRegistration = await fetch(`${baseUrl}/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: `environment-viewer-${randomUUID()}@example.test`,
          password: 'a sufficiently long password',
          organizationName: 'Environment Viewer'
        })
      });
      const viewer = await viewerRegistration.json();
      await pool.query(
        `INSERT INTO organization_memberships (organization_id, user_id, role)
         VALUES ($1, $2, 'VIEWER')`,
        [organizationId, viewer.user.id]
      );
      const viewerAuth = { authorization: 'Bear' + 'er ' + viewer.token };
      const viewerList = await fetch(`${baseUrl}/v1/projects/${project.id}/environments`, {
        headers: viewerAuth
      });
      assert.equal(viewerList.status, 200);
      assert.deepEqual((await viewerList.json()).environments.map(({ environment }) => environment), [
        'DEVELOPMENT',
        'STAGING'
      ]);

      const viewerCreate = await fetch(`${baseUrl}/v1/projects/${project.id}/environments`, {
        method: 'POST',
        headers: { ...viewerAuth, 'content-type': 'application/json' },
        body: JSON.stringify({ environment: 'PRODUCTION' })
      });
      assert.equal(viewerCreate.status, 403);
      assert.deepEqual(await viewerCreate.json(), { error: 'forbidden' });

      const audit = await pool.query(
        `SELECT details FROM audit_events
         WHERE resource_type = 'project' AND action = 'project.environment.create'
           AND resource_id = $1`,
        [project.id]
      );
      assert.deepEqual(audit.rows.map(({ details }) => details), [{ environment: 'STAGING' }]);
  });

  it('denies project-key management across organization boundaries', async () => {
    const responses = await Promise.all(['first', 'second'].map(async (label) => {
      const registration = await fetch(`${baseUrl}/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: `api-key-${label}-${randomUUID()}@example.test`,
          password: 'a sufficiently long password',
          organizationName: `${label} workspace`
        })
      });
      return registration.json();
    }));
    const [owner, outsider] = responses;
    const ownerOrganizationId = owner.user.organizations[0].id;
    const ownerAuth = { authorization: 'Bear' + 'er ' + owner.token };
    const outsiderAuth = { authorization: 'Bear' + 'er ' + outsider.token };
    const projectResponse = await fetch(`${baseUrl}/v1/projects`, {
      method: 'POST',
      headers: { ...ownerAuth, 'content-type': 'application/json' },
      body: JSON.stringify({ organizationId: ownerOrganizationId, name: 'Private project' })
    });
    const { project } = await projectResponse.json();

    const createForOtherTenant = await fetch(`${baseUrl}/v1/projects/${project.id}/api-keys`, {
      method: 'POST',
      headers: { ...outsiderAuth, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Unauthorized key' })
    });
    assert.equal(createForOtherTenant.status, 404);
    assert.deepEqual(await createForOtherTenant.json(), { error: 'not_found' });

    const invalidEnvironment = await fetch(`${baseUrl}/v1/projects/${project.id}/api-keys`, {
      method: 'POST',
      headers: { ...ownerAuth, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Unavailable production key', environment: 'PRODUCTION' })
    });
    assert.equal(invalidEnvironment.status, 409);
    assert.deepEqual(await invalidEnvironment.json(), { error: 'invalid_environment' });
  });
});
