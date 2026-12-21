-- DNS names are lowercase in all code paths. Each dns_name column refuses a name that is not, so
-- that "Example.com" and "example.com" cannot be two rows of one key.

-- CertMagic storage. Each value is AES-256-GCM ciphertext: nonce || sealed data. Compression
-- cannot make ciphertext smaller, so the TOAST table stores the value without the attempt.
CREATE TABLE certmagic_data (
    storage_key    text PRIMARY KEY,
    ciphertext     bytea STORAGE EXTERNAL NOT NULL,
    plaintext_size bigint NOT NULL, -- The length of the plaintext, for Stat.
    modified       timestamptz NOT NULL DEFAULT now()
);

-- Distributed locks with a lease. A lock is free when expires_at is in the past.
CREATE TABLE certmagic_locks (
    lock_name  text PRIMARY KEY,
    holder     text NOT NULL, -- The replica that holds the lock.
    expires_at timestamptz NOT NULL
);

-- Machines that have an identity. The ID is the hex SHA-256 of the public key (SPKI). Each
-- authenticated call updates a machine. Free space in each page lets these updates stay in the
-- page (HOT), because no index has the changed columns.
CREATE TABLE machines (
    id             text PRIMARY KEY,
    hostname       text NOT NULL, -- The host name that the machine sent at its first enrollment.
    state          text NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'revoked')),
    public_key     bytea NOT NULL, -- DER SPKI. The server signs identity certificates for this key.
    created        timestamptz NOT NULL DEFAULT now(),
    last_seen      timestamptz, -- The last enrollment or authenticated call.
    last_ip        inet, -- The source address of the last enrollment or authenticated call.
    enrollment_key text NOT NULL DEFAULT '', -- The key name of the last enrollment with a key.
    compromised    timestamptz -- The time of the first revoke as compromised. A new state removes it.
) WITH (fillfactor = 80);

-- The DNS names for which the policy gives "manual", and the decision of an administrator.
CREATE TABLE machine_names (
    machine_id text NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    dns_name   text NOT NULL CHECK (dns_name = lower(dns_name)),
    state      text NOT NULL CHECK (state IN ('pending', 'allowed', 'denied')),
    created    timestamptz NOT NULL DEFAULT now(),
    decided    timestamptz, -- The time of the decision of an administrator.
    PRIMARY KEY (machine_id, dns_name)
);

-- The actions of administrators through the admin API. The calls of machines go only to the
-- audit log on stdout.
CREATE TABLE admin_audit (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at  timestamptz NOT NULL DEFAULT now(),
    actor        text NOT NULL, -- The subject and the name from the token.
    admin_action text NOT NULL,
    machine_id   text NOT NULL,
    dns_names    text[] NOT NULL DEFAULT '{}',
    detail       text NOT NULL DEFAULT '' -- What an action changed, for an action with no machine and no DNS name.
);
-- The newest actions come first, with the ID as the tie breaker. The query needs no sort.
CREATE INDEX admin_audit_occurred_at ON admin_audit (occurred_at DESC, id DESC);
-- An audit entry cannot change. store.Prune can still delete old entries.
CREATE FUNCTION admin_audit_no_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'an admin_audit entry cannot change';
END
$$;
CREATE TRIGGER admin_audit_no_update BEFORE UPDATE ON admin_audit
    FOR EACH ROW EXECUTE FUNCTION admin_audit_no_update();

-- The state of each certificate on a machine, as the machine reports it. Each report replaces
-- the row of the name, so the table has the same free space as machines.
CREATE TABLE certificate_status (
    machine_id    text NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    dns_name      text NOT NULL CHECK (dns_name = lower(dns_name)),
    delivered     jsonb, -- The CertificateInfo of the API that the client wrote last, as protojson.
    check_address text NOT NULL DEFAULT '',
    served        jsonb, -- The CertificateInfo that the check address shows, as protojson.
    check_error   text NOT NULL DEFAULT '',
    reported      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (machine_id, dns_name)
) WITH (fillfactor = 80);

-- Enrollment keys. The database holds only the hash. The administrator sees the key once, when
-- the server makes it.
CREATE TABLE enrollment_keys (
    key_name   text PRIMARY KEY,
    sha256     text NOT NULL UNIQUE, -- Hex SHA-256 of the key.
    expires    timestamptz, -- NULL means that the key does not expire.
    max_uses   integer CHECK (max_uses > 0), -- NULL means no limit.
    uses       integer NOT NULL DEFAULT 0 CHECK (uses >= 0 AND (max_uses IS NULL OR uses <= max_uses)),
    created    timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL
);

-- The policy rules. The first rule that matches decides. sort_order gives the order. Two rules
-- cannot have the same sort_order. The constraint is deferred, so a swap of two values in one
-- statement works.
CREATE TABLE policy_rules (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sort_order    integer NOT NULL UNIQUE DEFERRABLE INITIALLY DEFERRED,
    decision      text NOT NULL CHECK (decision IN ('allow', 'manual', 'deny')),
    name_patterns text[] NOT NULL DEFAULT '{}',
    hostnames     text[] NOT NULL DEFAULT '{}',
    cidrs         text[] NOT NULL DEFAULT '{}',
    key_names     text[] NOT NULL DEFAULT '{}', -- Names of enrollment keys.
    note          text NOT NULL DEFAULT ''
);

-- The actions when no rule matches. The table has one row.
CREATE TABLE policy_defaults (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    with_key    text NOT NULL DEFAULT 'manual' CHECK (with_key IN ('allow', 'manual', 'deny')),
    without_key text NOT NULL DEFAULT 'manual' CHECK (without_key IN ('allow', 'manual', 'deny'))
);
INSERT INTO policy_defaults DEFAULT VALUES;

-- The result of each ACME order of the server. The Insights page counts them against the rate
-- limits of the CA. The server removes old rows (see Prune).
CREATE TABLE acme_events (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    dns_name      text NOT NULL CHECK (dns_name = lower(dns_name)),
    success       boolean NOT NULL,
    renewal       boolean NOT NULL,
    error_message text NOT NULL DEFAULT '',
    -- The ACME problem type, if the CA answered with an error. A failure without it never reached
    -- the CA, so it does not count against the rate limits.
    problem       text NOT NULL DEFAULT ''
);
CREATE INDEX acme_events_occurred_at ON acme_events (occurred_at);

-- The new ACME orders that each machine started, one row for each name. The server limits them
-- for each machine.
CREATE TABLE machine_orders (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    machine_id text NOT NULL,
    dns_name   text NOT NULL CHECK (dns_name = lower(dns_name)),
    ordered_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_orders_machine ON machine_orders (machine_id, ordered_at);
CREATE INDEX machine_orders_ordered_at ON machine_orders (ordered_at);

-- A DNS name that the server does not order a certificate for, until the time. A failed order
-- starts the pause. The time grows with each failure and with the Retry-After hint of the CA.
-- A success or an administrator removes the pause.
CREATE TABLE acme_pauses (
    dns_name     text PRIMARY KEY CHECK (dns_name = lower(dns_name)),
    failures     integer NOT NULL,
    paused_until timestamptz NOT NULL,
    reason       text NOT NULL DEFAULT '',
    updated      timestamptz NOT NULL DEFAULT now()
);

-- The last forced renewal of each DNS name. All replicas share it, so that the limit of one
-- forced renewal in each hour is the same on each replica. The lease is not null while a replica
-- renews the name. If the replica stops, the lease ends and another replica can claim the name.
CREATE TABLE renew_claims (
    dns_name text PRIMARY KEY CHECK (dns_name = lower(dns_name)),
    claimed  timestamptz NOT NULL,
    lease    timestamptz
);

-- Settings that an administrator changes at run time. All replicas read them. A missing row means
-- the default of the server.
CREATE TABLE settings (
    setting_key   text PRIMARY KEY,
    setting_value text NOT NULL,
    updated       timestamptz NOT NULL DEFAULT now()
);

-- The ACME orders that run now. A replica writes a row when CertMagic starts an order, and the
-- result of the order removes it. A replica that stops during an order leaves its row, so the
-- Insights page and the rate limit check ignore a row that is older than the longest order (see
-- ListOrders). The server removes old rows (see Prune).
CREATE TABLE acme_orders (
    dns_name text PRIMARY KEY CHECK (dns_name = lower(dns_name)),
    renewal  boolean NOT NULL,
    started  timestamptz NOT NULL DEFAULT now()
);

-- The certificates that the server got, one row for each certificate. CertMagic keeps only the
-- newest certificate of a name, so this history has the data about the older ones: no
-- certificate and no private key. The server removes old rows (see Prune).
CREATE TABLE certificate_history (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dns_name text NOT NULL CHECK (dns_name = lower(dns_name)),
    sha256   text NOT NULL,
    info     jsonb NOT NULL, -- The CertificateInfo of the API, as protojson.
    renewal  boolean NOT NULL,
    obtained timestamptz NOT NULL DEFAULT now(),
    UNIQUE (dns_name, sha256)
);
CREATE INDEX certificate_history_obtained ON certificate_history (obtained);

-- The messages that the server sent to the chat webhook. A row makes sure that one message goes out
-- for each subject in a period, also when many replicas find the same event. The subject is a DNS
-- name or a machine ID, or empty. The server removes old rows (see Prune).
CREATE TABLE notifications (
    kind    text NOT NULL CHECK (kind IN ('order_failed', 'enrolled', 'expiring', 'expiry_check')),
    subject text NOT NULL,
    sent_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, subject)
);

-- Certificates that the server replaced for a compromised machine, and that the CA did not revoke
-- yet. The row has the public certificate only, never a key. The next compromised revoke of a
-- machine with the name revokes the certificate again and removes the row. A certificate that has
-- expired needs no revoke, so the server removes its row then. Prune does not remove these rows.
CREATE TABLE pending_revocations (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dns_name      text NOT NULL CHECK (dns_name = lower(dns_name)),
    certificate   text NOT NULL,
    created       timestamptz NOT NULL DEFAULT now(),
    error_message text NOT NULL DEFAULT ''
);
CREATE INDEX pending_revocations_dns_name ON pending_revocations (dns_name);
