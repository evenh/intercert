-- CertMagic storage. Each value is AES-256-GCM ciphertext: nonce || sealed data.
CREATE TABLE certmagic_data (
    key      text PRIMARY KEY,
    value    bytea NOT NULL,
    size     bigint NOT NULL, -- length of the plaintext, for Stat
    modified timestamptz NOT NULL DEFAULT now()
);

-- Distributed locks with a lease. A lock is free when expires_at is in the past.
CREATE TABLE certmagic_locks (
    name       text PRIMARY KEY,
    owner      text NOT NULL,
    expires_at timestamptz NOT NULL
);

-- Machines that have an identity. The ID is the hex SHA-256 of the public key (SPKI).
CREATE TABLE machines (
    id             text PRIMARY KEY,
    hostname       text NOT NULL, -- The host name that the machine sent at its first enrollment.
    state          text NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'revoked')),
    public_key     bytea NOT NULL, -- DER SPKI. The server signs identity certificates for this key.
    created        timestamptz NOT NULL DEFAULT now(),
    last_seen      timestamptz, -- The last enrollment or authenticated call.
    last_ip        inet, -- The source address of the last enrollment or authenticated call.
    enrollment_key text NOT NULL DEFAULT '' -- The key name of the last enrollment with a key.
);

-- The DNS names for which the policy gives "manual", and the decision of an administrator.
CREATE TABLE machine_names (
    machine_id text NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    dns_name   text NOT NULL,
    state      text NOT NULL CHECK (state IN ('pending', 'allowed', 'denied')),
    created    timestamptz NOT NULL DEFAULT now(),
    decided    timestamptz, -- The time of the decision of an administrator.
    PRIMARY KEY (machine_id, dns_name)
);

-- The actions of administrators through the admin API. The calls of machines go only to the
-- audit log on stdout.
CREATE TABLE admin_audit (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL, -- The subject and the name from the token.
    action     text NOT NULL,
    machine_id text NOT NULL,
    dns_names  text[] NOT NULL DEFAULT '{}',
    detail     text NOT NULL DEFAULT '' -- What an action changed, for an action with no machine and no DNS name.
);
-- The newest actions come first, with the ID as the tie breaker. The query needs no sort.
CREATE INDEX admin_audit_at ON admin_audit (at DESC, id DESC);

-- The state of each certificate on a machine, as the machine reports it. Each report replaces
-- the row of the name.
CREATE TABLE certificate_status (
    machine_id    text NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    dns_name      text NOT NULL,
    delivered     jsonb, -- The CertificateInfo of the API that the client wrote last, as protojson.
    check_address text NOT NULL DEFAULT '',
    served        jsonb, -- The CertificateInfo that the check address shows, as protojson.
    check_error   text NOT NULL DEFAULT '',
    reported      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (machine_id, dns_name)
);

-- Enrollment keys. The database holds only the hash. The administrator sees the key once, when
-- the server makes it.
CREATE TABLE enrollment_keys (
    name       text PRIMARY KEY,
    sha256     text NOT NULL UNIQUE, -- Hex SHA-256 of the key.
    expires    timestamptz, -- NULL means that the key does not expire.
    created    timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL
);

-- The policy rules. The first rule that matches decides. The order is the rank. Two rules cannot
-- have the same rank. The constraint is deferred, so a swap of two ranks in one statement works.
CREATE TABLE policy_rules (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rank      integer NOT NULL UNIQUE DEFERRABLE INITIALLY DEFERRED,
    action    text NOT NULL CHECK (action IN ('allow', 'manual', 'deny')),
    names     text[] NOT NULL DEFAULT '{}',
    hostnames text[] NOT NULL DEFAULT '{}',
    cidrs     text[] NOT NULL DEFAULT '{}',
    keys      text[] NOT NULL DEFAULT '{}', -- Names of enrollment keys.
    note      text NOT NULL DEFAULT ''
);

-- The actions when no rule matches, and whether the server read the initial policy from its
-- configuration file. The table has one row.
CREATE TABLE policy_defaults (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    with_key    text NOT NULL DEFAULT 'manual' CHECK (with_key IN ('allow', 'manual', 'deny')),
    without_key text NOT NULL DEFAULT 'manual' CHECK (without_key IN ('allow', 'manual', 'deny'))
);
INSERT INTO policy_defaults DEFAULT VALUES;

-- The result of each ACME order of the server. The Insights page counts them against the rate
-- limits of the CA. The server removes old rows (see Prune).
CREATE TABLE acme_events (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at       timestamptz NOT NULL DEFAULT now(),
    dns_name text NOT NULL,
    success  boolean NOT NULL,
    renewal  boolean NOT NULL,
    error    text NOT NULL DEFAULT '',
    -- The ACME problem type, if the CA answered with an error. A failure without it never reached
    -- the CA, so it does not count against the rate limits.
    problem  text NOT NULL DEFAULT ''
);
CREATE INDEX acme_events_at ON acme_events (at);

-- The new ACME orders that each machine started, one row for each name. The server limits them
-- for each machine.
CREATE TABLE machine_orders (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    machine_id text NOT NULL,
    dns_name   text NOT NULL,
    at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_orders_machine ON machine_orders (machine_id, at);
CREATE INDEX machine_orders_at ON machine_orders (at);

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

-- The ACME orders that run now. A replica writes a row when CertMagic starts an order, and the
-- result of the order removes it. A replica that stops during an order leaves its row, so the
-- Insights page ignores a row that is older than the longest order (see ListOrders). The server
-- removes old rows (see Prune).
CREATE TABLE acme_orders (
    dns_name text PRIMARY KEY,
    renewal  boolean NOT NULL,
    started  timestamptz NOT NULL DEFAULT now()
);

-- The certificates that the server got, one row for each certificate. CertMagic keeps only the
-- newest certificate of a name, so this history has the data about the older ones: no
-- certificate and no private key. The server removes old rows (see Prune).
CREATE TABLE certificate_history (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dns_name text NOT NULL,
    sha256   text NOT NULL,
    info     jsonb NOT NULL, -- The CertificateInfo of the API, as protojson.
    renewal  boolean NOT NULL,
    obtained timestamptz NOT NULL DEFAULT now(),
    UNIQUE (dns_name, sha256)
);
CREATE INDEX certificate_history_obtained ON certificate_history (obtained);

-- DNS names are lowercase in all code paths. The database refuses a name that is not, so that
-- "Example.com" and "example.com" cannot be two rows of one key.
ALTER TABLE machine_names ADD CONSTRAINT machine_names_lower CHECK (dns_name = lower(dns_name));
ALTER TABLE certificate_status ADD CONSTRAINT certificate_status_lower CHECK (dns_name = lower(dns_name));
ALTER TABLE acme_pauses ADD CONSTRAINT acme_pauses_lower CHECK (dns_name = lower(dns_name));
ALTER TABLE renew_claims ADD CONSTRAINT renew_claims_lower CHECK (dns_name = lower(dns_name));
ALTER TABLE acme_orders ADD CONSTRAINT acme_orders_lower CHECK (dns_name = lower(dns_name));

-- Each authenticated call updates a machine, and each reconcile replaces a status. Free space in
-- each page lets these updates stay in the page (HOT), because no index has the changed columns.
ALTER TABLE machines SET (fillfactor = 80);
ALTER TABLE certificate_status SET (fillfactor = 80);

-- The values are AES-256-GCM ciphertext, so compression cannot make them smaller. Store them in
-- the TOAST table without the attempt to compress them.
ALTER TABLE certmagic_data ALTER COLUMN value SET STORAGE EXTERNAL;
