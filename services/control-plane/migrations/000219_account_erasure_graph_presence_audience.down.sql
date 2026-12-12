-- 000219_account_erasure_graph_presence_audience.down.sql
-- Drops the stored graph-presence audience. A pending job then reconciles
-- graph presence only for the servers the account still belongs to.
ALTER TABLE account_erasure_jobs DROP COLUMN IF EXISTS graph_presence_audience;
