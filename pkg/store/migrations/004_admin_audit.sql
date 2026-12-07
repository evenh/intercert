-- The actions of administrators through the admin API. The calls of machines go only to the
-- audit log on stdout.
CREATE TABLE admin_audit (
    id         bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL, -- The subject and the name from the token.
    action     text NOT NULL,
    machine_id text NOT NULL,
    dns_names  text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX admin_audit_at ON admin_audit (at DESC);
