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
