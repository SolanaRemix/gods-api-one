CREATE TABLE project_api_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL,
  project_id uuid NOT NULL,
  environment project_environment NOT NULL,
  name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  token_prefix text NOT NULL CHECK (length(token_prefix) BETWEEN 8 AND 24),
  created_by_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  expires_at timestamptz,
  revoked_at timestamptz,
  FOREIGN KEY (organization_id, project_id)
    REFERENCES projects (organization_id, id)
    ON DELETE CASCADE
);

CREATE INDEX project_api_keys_project_created_idx
  ON project_api_keys (project_id, created_at DESC);

CREATE INDEX project_api_keys_org_project_idx
  ON project_api_keys (organization_id, project_id, environment);

CREATE INDEX project_api_keys_active_hash_idx
  ON project_api_keys (token_hash)
  WHERE revoked_at IS NULL;
