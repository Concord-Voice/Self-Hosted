-- Only roll back after verifying there are no policy records to preserve.
DROP TABLE IF EXISTS link_preview_policies;
