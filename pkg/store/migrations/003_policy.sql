-- The name of the enrollment key of the last enrollment that had a key. Empty if none.
ALTER TABLE machines ADD COLUMN enrollment_key text NOT NULL DEFAULT '';

-- The DNS names for which the policy gives "manual", and the decision of an administrator.
CREATE TABLE machine_names (
    machine_id text NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    dns_name   text NOT NULL,
    state      text NOT NULL CHECK (state IN ('pending', 'allowed', 'denied')),
    created    timestamptz NOT NULL DEFAULT now(),
    decided    timestamptz, -- The time of the decision of an administrator.
    PRIMARY KEY (machine_id, dns_name)
);
