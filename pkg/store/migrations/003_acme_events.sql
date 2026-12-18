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
