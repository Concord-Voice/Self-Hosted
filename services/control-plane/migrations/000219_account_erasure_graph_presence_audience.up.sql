-- 000219_account_erasure_graph_presence_audience.up.sql
-- The Custom Status audience the erasure request read for the graph-presence
-- capture: the stored custom-text audience when the account shows a Custom
-- Status, otherwise empty. The final step hands it to the capture as its prior
-- audience, so the co-members of servers the job left in earlier batches are
-- reconciled.
ALTER TABLE account_erasure_jobs
    ADD COLUMN graph_presence_audience UUID[] NOT NULL DEFAULT '{}';
