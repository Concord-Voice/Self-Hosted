-- No-op down migration: FK validation is a metadata-only strengthening of
-- constraints created in 000283; reverting to 000283 keeps them intact.
SELECT 1;
