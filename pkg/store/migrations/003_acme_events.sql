-- The result of each ACME order of the server. The Insights page counts them against the rate
-- limits of the CA. The server removes old rows (see Prune).
CREATE TABLE acme_events (
    id       bigserial PRIMARY KEY,
    time     timestamptz NOT NULL DEFAULT now(),
    dns_name text NOT NULL,
    success  boolean NOT NULL,
    renewal  boolean NOT NULL,
    error    text NOT NULL DEFAULT ''
);
CREATE INDEX acme_events_time ON acme_events (time);

-- The new ACME orders that each machine started. The server limits them for each machine.
CREATE TABLE machine_orders (
    id         bigserial PRIMARY KEY,
    machine_id text NOT NULL,
    time       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_orders_machine ON machine_orders (machine_id, time);
CREATE INDEX machine_orders_time ON machine_orders (time);
