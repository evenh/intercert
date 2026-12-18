-- DNS names are lowercase in all code paths. Make the database refuse a name that is not, so that
-- "Example.com" and "example.com" cannot be two rows of one key. Add each check as NOT VALID and
-- validate it, so the validation holds only a light lock.
ALTER TABLE machine_names ADD CONSTRAINT machine_names_lower CHECK (dns_name = lower(dns_name)) NOT VALID;
ALTER TABLE machine_names VALIDATE CONSTRAINT machine_names_lower;
ALTER TABLE certificate_status ADD CONSTRAINT certificate_status_lower CHECK (dns_name = lower(dns_name)) NOT VALID;
ALTER TABLE certificate_status VALIDATE CONSTRAINT certificate_status_lower;
ALTER TABLE acme_pauses ADD CONSTRAINT acme_pauses_lower CHECK (dns_name = lower(dns_name)) NOT VALID;
ALTER TABLE acme_pauses VALIDATE CONSTRAINT acme_pauses_lower;
ALTER TABLE renew_claims ADD CONSTRAINT renew_claims_lower CHECK (dns_name = lower(dns_name)) NOT VALID;
ALTER TABLE renew_claims VALIDATE CONSTRAINT renew_claims_lower;
ALTER TABLE acme_orders ADD CONSTRAINT acme_orders_lower CHECK (dns_name = lower(dns_name)) NOT VALID;
ALTER TABLE acme_orders VALIDATE CONSTRAINT acme_orders_lower;

-- The order of the rules is their position. Two rules cannot have the same position. The
-- constraint is deferred, so a swap of two positions in one statement works.
ALTER TABLE policy_rules ADD CONSTRAINT policy_rules_position_key UNIQUE (position) DEFERRABLE INITIALLY DEFERRED;

-- Each authenticated call and each presence tick updates a machine. Free space in each page lets
-- these updates stay in the page (HOT), because no index has last_seen or last_ip.
ALTER TABLE machines SET (fillfactor = 80);
ALTER TABLE certificate_status SET (fillfactor = 80); -- Each reconcile replaces a row.

-- The values are AES-256-GCM ciphertext, so compression cannot make them smaller. Store them in
-- the TOAST table without the attempt to compress them.
ALTER TABLE certmagic_data ALTER COLUMN value SET STORAGE EXTERNAL;
