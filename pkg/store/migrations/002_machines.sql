-- Machines that have an identity. The ID is the hex SHA-256 of the public key (SPKI).
CREATE TABLE machines (
    id         text PRIMARY KEY,
    hostname   text NOT NULL, -- The host name that the machine claimed at its last enrollment.
    state      text NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'revoked')),
    public_key bytea NOT NULL, -- DER SPKI. The server signs identity certificates for this key.
    created    timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz, -- The last enrollment or authenticated call.
    last_ip    inet -- The source address of the last enrollment or authenticated call.
);
