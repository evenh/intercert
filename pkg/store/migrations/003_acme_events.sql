-- The result of each ACME order of the server. The Insights page counts them against the rate
-- limits of the CA. The server keeps the rows for 30 days.
CREATE TABLE acme_events (
    id       bigserial PRIMARY KEY,
    time     timestamptz NOT NULL DEFAULT now(),
    dns_name text NOT NULL,
    success  boolean NOT NULL,
    renewal  boolean NOT NULL,
    error    text NOT NULL DEFAULT ''
);
CREATE INDEX acme_events_time ON acme_events (time);
