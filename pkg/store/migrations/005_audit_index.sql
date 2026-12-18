-- intercert:no-transaction
-- The newest actions come first, with the ID as the tie breaker. This index serves the query
-- without a sort. The next migration removes the old index.
CREATE INDEX CONCURRENTLY IF NOT EXISTS admin_audit_at_id ON admin_audit (at DESC, id DESC)
