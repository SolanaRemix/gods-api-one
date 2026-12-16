import { AuthError } from './auth.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MANAGER_ROLES = new Set(['OWNER', 'ADMIN']);
const ENVIRONMENTS = new Set(['DEVELOPMENT', 'STAGING', 'PRODUCTION']);

function validateProjectId(projectId) {
  if (typeof projectId !== 'string' || !UUID_PATTERN.test(projectId)) {
    throw new AuthError('invalid_request', 400);
  }
}

async function findProjectMembership(client, userId, projectId, lock = false) {
  const { rows } = await client.query(
    `SELECT p.organization_id, m.role
     FROM projects p
     JOIN organization_memberships m ON m.organization_id = p.organization_id
     WHERE p.id = $1 AND m.user_id = $2
     ${lock ? 'FOR SHARE OF p, m' : ''}`,
    [projectId, userId]
  );
  return rows[0] ?? null;
}

export async function listProjectEnvironments(pool, userId, projectId) {
  validateProjectId(projectId);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const membership = await findProjectMembership(client, userId, projectId, true);
    if (!membership) throw new AuthError('not_found', 404);
    const { rows } = await client.query(
      `SELECT environment, created_at AS "createdAt"
       FROM project_environments
       WHERE project_id = $1
       ORDER BY environment`,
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

export async function createProjectEnvironment(pool, userId, projectId, input, requestId) {
  validateProjectId(projectId);
  const environment = input?.environment;
  if (typeof environment !== 'string' || !ENVIRONMENTS.has(environment)) {
    throw new AuthError('invalid_request', 400);
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const membership = await findProjectMembership(client, userId, projectId, true);
    if (!membership) throw new AuthError('not_found', 404);
    if (!MANAGER_ROLES.has(membership.role)) throw new AuthError('forbidden', 403);
    try {
      await client.query(
        `INSERT INTO project_environments (project_id, organization_id, environment)
         VALUES ($1, $2, $3)`,
        [projectId, membership.organization_id, environment]
      );
    } catch (error) {
      if (error.code === '23505') throw new AuthError('environment_exists', 409);
      throw error;
    }

    await client.query(
      `INSERT INTO audit_events
        (organization_id, actor_user_id, action, resource_type, resource_id, request_id, details)
       VALUES ($1, $2, 'project.environment.create', 'project', $3, $4, $5)`,
      [membership.organization_id, userId, projectId, requestId, JSON.stringify({ environment })]
    );
    await client.query('COMMIT');
    return { projectId, environment };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
