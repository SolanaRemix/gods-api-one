ALTER TABLE project_api_keys
  DROP CONSTRAINT project_api_keys_project_environment_fk;

ALTER TABLE project_api_keys
  ADD CONSTRAINT project_api_keys_project_environment_fk
  FOREIGN KEY (project_id, environment)
  REFERENCES project_environments (project_id, environment)
  ON DELETE NO ACTION
  DEFERRABLE INITIALLY DEFERRED;
