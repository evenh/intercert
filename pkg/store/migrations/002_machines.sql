-- Machines that have an identity. The ID is the hex SHA-256 of the public key (SPKI).
CREATE TABLE machines (
    id       text PRIMARY KEY,
    hostname text NOT NULL,
    state    text NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'revoked')),
    created  timestamptz NOT NULL DEFAULT now()
);
