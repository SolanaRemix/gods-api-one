import { AuthError } from './auth.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PROJECT_CREATOR_ROLES = new Set(['OWNER', 'ADMIN', 'DEVELOPER']);
const PROJECT_DELETER_ROLES = new Set(['OWNER', 'ADMIN']);

function validateOrganizationId(organizationId) {
  if (typeof organizationId !== 'string' || !UUID_PATTERN.test(organizationId)) {
    throw new AuthError('invalid_request', 400);
  }
}

async function findMembership(client, organizationId, userId) {
  const { rows } = await client.query(
    'SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2 FOR SHARE',
    [organizationId, userId]
  );
  return rows[0] ?? null;
}

export async function listProjects(pool, userId, organizationId) {
  validateOrganizationId(organizationId);
  const { rows } = await pool.query(
    `SELECT EXISTS (
       SELECT 1 FROM organization_memberships
       WHERE organization_id = $1 AND user_id = $2
     ) AS authorized,
     COALESCE(
       json_agg(json_build_object(
         'id', p.id,
         'organizationId', p.organization_id,
         'name', p.name,
         'createdAt', p.created_at
       ) ORDER BY p.created_at, p.id) FILTER (WHERE p.id IS NOT NULL),
       '[]'::json
     ) AS projects
     FROM (SELECT 1) AS one
     LEFT JOIN projects p ON p.organization_id = $1
       AND EXISTS (
         SELECT 1 FROM organization_memberships
         WHERE organization_id = $1 AND user_id = $2
       )`,
    [organizationId, userId]
  );
  if (!rows[0].authorized) throw new AuthError('not_found', 404);
  return rows[0].projects;
}

export async function createProject(pool, userId, { organizationId, name }, requestId) {
  validateOrganizationId(organizationId);
  const normalizedName = typeof name === 'string' ? name.trim() : '';
  if (normalizedName.length < 1 || normalizedName.length > 160) {
    throw new AuthError('invalid_request', 400);
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const membership = await findMembership(client, organizationId, userId);
    if (!membership) throw new AuthError('not_found', 404);
    if (!PROJECT_CREATOR_ROLES.has(membership.role)) {
      throw new AuthError('forbidden', 403);
    }

    const { rows } = await client.query(
      `INSERT INTO projects (organization_id, name)
       VALUES ($1, $2)
       RETURNING id, organization_id AS "organizationId", name, created_at AS "createdAt"`,
      [organizationId, normalizedName]
    );
    const project = rows[0];
    await client.query(
      `INSERT INTO project_environments (project_id, organization_id, environment)
       VALUES ($1, $2, 'DEVELOPMENT')`,
      [project.id, organizationId]
    );
    await client.query(
      `INSERT INTO audit_events (organization_id, actor_user_id, action, resource_type, resource_id, request_id)
       VALUES ($1, $2, 'project.create', 'project', $3, $4)`,
      [organizationId, userId, project.id, requestId]
    );
    await client.query('COMMIT');
    return project;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export async function deleteProject(pool, userId, projectId, requestId) {
  if (typeof projectId !== 'string' || !UUID_PATTERN.test(projectId)) {
    throw new AuthError('invalid_request', 400);
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: projectRows } = await client.query(
      `SELECT p.organization_id, m.role
       FROM projects p
       JOIN organization_memberships m ON m.organization_id = p.organization_id
       WHERE p.id = $1 AND m.user_id = $2
       FOR UPDATE OF p, m`,
      [projectId, userId]
    );
    const project = projectRows[0];
    if (!project) throw new AuthError('not_found', 404);
    if (!PROJECT_DELETER_ROLES.has(project.role)) {
      throw new AuthError('forbidden', 403);
    }

    const deleted = await client.query(
      'DELETE FROM projects WHERE id = $1 AND organization_id = $2 RETURNING id',
      [projectId, project.organization_id]
    );
    if (deleted.rowCount !== 1) throw new AuthError('not_found', 404);

    await client.query(
      `INSERT INTO audit_events (organization_id, actor_user_id, action, resource_type, resource_id, request_id)
       VALUES ($1, $2, 'project.delete', 'project', $3, $4)`,
      [project.organization_id, userId, projectId, requestId]
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}
