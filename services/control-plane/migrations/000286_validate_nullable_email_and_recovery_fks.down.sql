-- No-op down migration: constraint validation is a metadata-only strengthening
-- of constraints created in 000285; reverting to 000285 keeps them intact.
SELECT 1;
