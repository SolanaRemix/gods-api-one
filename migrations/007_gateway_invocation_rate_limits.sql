CREATE TABLE gateway_invocation_rate_limits (
  bucket_hash bytea PRIMARY KEY CHECK (octet_length(bucket_hash) = 32),
  attempts integer NOT NULL CHECK (attempts > 0),
  window_started_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  blocked_until timestamptz,
  CHECK (expires_at > window_started_at),
  CHECK (blocked_until IS NULL OR
    (blocked_until >= window_started_at AND blocked_until <= expires_at))
);

CREATE INDEX gateway_invocation_rate_limits_expiry_idx
  ON gateway_invocation_rate_limits (expires_at);
