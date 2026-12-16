ALTER TABLE project_api_keys
  ADD COLUMN scopes text[] NOT NULL DEFAULT ARRAY['gateway:invoke']::text[],
  ADD CONSTRAINT project_api_keys_scopes_nonempty CHECK (cardinality(scopes) > 0),
  ADD CONSTRAINT project_api_keys_scopes_supported
    CHECK (scopes <@ ARRAY['gateway:invoke']::text[]);
