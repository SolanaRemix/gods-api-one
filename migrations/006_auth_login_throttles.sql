CREATE TABLE auth_login_throttles (
  bucket_hash bytea PRIMARY KEY CHECK (octet_length(bucket_hash) = 32),
  attempts integer NOT NULL CHECK (attempts > 0),
  window_started_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  blocked_until timestamptz,
  CHECK (expires_at > window_started_at),
  CHECK (blocked_until IS NULL OR
    (blocked_until >= window_started_at AND blocked_until <= expires_at))
);

CREATE INDEX auth_login_throttles_expiry_idx
  ON auth_login_throttles (expires_at);
