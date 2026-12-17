-- The last forced renewal of each DNS name. All replicas share it, so that the limit of one
-- forced renewal in each hour is the same on each replica.
CREATE TABLE renew_claims (
    dns_name text PRIMARY KEY,
    claimed  timestamptz NOT NULL
);
