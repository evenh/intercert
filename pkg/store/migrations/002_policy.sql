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
    without_key text NOT NULL DEFAULT 'manual' CHECK (without_key IN ('allow', 'manual', 'deny')),
    seeded      boolean NOT NULL DEFAULT false
);
INSERT INTO policy_defaults DEFAULT VALUES;

-- What an action changed, for the actions that have no machine and no DNS name.
ALTER TABLE admin_audit ADD COLUMN detail text NOT NULL DEFAULT '';
