-- The ACME orders that run now. A replica writes a row when CertMagic starts an order, and the
-- result of the order removes it. A replica that stops during an order leaves its row, so the
-- Insights page ignores a row that is older than the longest order (see ListOrders). The server
-- removes old rows (see Prune).
CREATE TABLE acme_orders (
    dns_name text PRIMARY KEY,
    renewal  boolean NOT NULL,
    started  timestamptz NOT NULL DEFAULT now()
);

-- The certificates that the server got, one row for each certificate. CertMagic keeps only the
-- newest certificate of a name, so this history has the data about the older ones: no
-- certificate and no private key. The server removes old rows (see Prune).
CREATE TABLE certificate_history (
    id       bigserial PRIMARY KEY,
    dns_name text NOT NULL,
    sha256   text NOT NULL,
    info     jsonb NOT NULL, -- The CertificateInfo of the API, as protojson.
    renewal  boolean NOT NULL,
    obtained timestamptz NOT NULL DEFAULT now(),
    UNIQUE (dns_name, sha256)
);
CREATE INDEX certificate_history_obtained ON certificate_history (obtained);
