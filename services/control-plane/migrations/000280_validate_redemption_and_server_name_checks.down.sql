-- No-op on rollback: PostgreSQL has no UNVALIDATE CONSTRAINT, and 000279 down
-- drops these constraints.
SELECT 1;
