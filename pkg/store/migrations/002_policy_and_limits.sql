-- Enrollment keys. The database holds only the hash. The administrator sees the key once, when
-- the server makes it.
CREATE TABLE enrollment_keys (
    name       text PRIMARY KEY,
    sha256     text NOT NULL UNIQUE, -- Hex SHA-256 of the key.
    expires    timestamptz, -- NULL means that the key does not expire.
    created    timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL
);

-- The policy rules. The first rule that matches decides. The order is the position.
CREATE TABLE policy_rules (
    id        bigserial PRIMARY KEY,
    position  integer NOT NULL,
    action    text NOT NULL CHECK (action IN ('allow', 'manual', 'deny')),
    names     text[] NOT NULL DEFAULT '{}',
    hostnames text[] NOT NULL DEFAULT '{}',
    cidrs     text[] NOT NULL DEFAULT '{}',
    keys      text[] NOT NULL DEFAULT '{}', -- Names of enrollment keys.
    comment   text NOT NULL DEFAULT ''
);

-- The actions when no rule matches, and whether the server read the initial policy from its
-- configuration file. The table has one row.
CREATE TABLE policy_defaults (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    with_key    text NOT NULL DEFAULT 'manual' CHECK (with_key IN ('allow', 'manual', 'deny')),
    without_key text NOT NULL DEFAULT 'manual' CHECK (without_key IN ('allow', 'manual', 'deny'))
);
INSERT INTO policy_defaults DEFAULT VALUES;

-- What an action changed, for the actions that have no machine and no DNS name.
ALTER TABLE admin_audit ADD COLUMN detail text NOT NULL DEFAULT '';

-- The result of each ACME order of the server. The Insights page counts them against the rate
-- limits of the CA. The server removes old rows (see Prune).
CREATE TABLE acme_events (
    id       bigserial PRIMARY KEY,
    time     timestamptz NOT NULL DEFAULT now(),
    dns_name text NOT NULL,
    success  boolean NOT NULL,
    renewal  boolean NOT NULL,
    error    text NOT NULL DEFAULT '',
    -- The ACME problem type, if the CA answered with an error. A failure without it never reached
    -- the CA, so it does not count against the rate limits.
    problem  text NOT NULL DEFAULT ''
);
CREATE INDEX acme_events_time ON acme_events (time);

-- The new ACME orders that each machine started, one row for each name. The server limits them
-- for each machine.
CREATE TABLE machine_orders (
    id         bigserial PRIMARY KEY,
    machine_id text NOT NULL,
    dns_name   text NOT NULL,
    time       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_orders_machine ON machine_orders (machine_id, time);
CREATE INDEX machine_orders_time ON machine_orders (time);

-- A DNS name that the server does not order a certificate for, until the time. A failed order
-- starts the pause. The time grows with each failure and with the Retry-After hint of the CA.
-- A success or an administrator removes the pause.
CREATE TABLE acme_pauses (
    dns_name text PRIMARY KEY,
    failures integer NOT NULL,
    until    timestamptz NOT NULL,
    reason   text NOT NULL DEFAULT '',
    updated  timestamptz NOT NULL DEFAULT now()
);

-- The last forced renewal of each DNS name. All replicas share it, so that the limit of one
-- forced renewal in each hour is the same on each replica. The lease is not null while a replica
-- renews the name. If the replica stops, the lease ends and another replica can claim the name.
CREATE TABLE renew_claims (
    dns_name text PRIMARY KEY,
    claimed  timestamptz NOT NULL,
    lease    timestamptz
);

-- Settings that an administrator changes at run time. All replicas read them. A missing row means
-- the default of the server.
CREATE TABLE settings (
    key     text PRIMARY KEY,
    value   text NOT NULL,
    updated timestamptz NOT NULL DEFAULT now()
);
