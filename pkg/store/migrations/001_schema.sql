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
    id         bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL, -- The subject and the name from the token.
    action     text NOT NULL,
    machine_id text NOT NULL,
    dns_names  text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX admin_audit_at ON admin_audit (at DESC);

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
