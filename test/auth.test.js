import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { Pool } from 'pg';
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

  after(async () => {
    if (server?.listening) {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
    }
    await pool?.end();
  });

  it('registers a user, creates an owner organization, and stores only a session hash', async () => {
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
      'SELECT token_hash FROM auth_sessions WHERE user_id = $1',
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
});
