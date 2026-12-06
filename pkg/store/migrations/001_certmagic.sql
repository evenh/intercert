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
