-- The sessions that hand out the same credentials again share a lineage:
-- the session of an offer and those its refresh token started. Empty in
-- sessions from before this migration, and then the session's own id.
ALTER TABLE sessions ADD COLUMN lineage text NOT NULL DEFAULT '';

-- Which batch a status list entry belongs to, so the copies of an earlier
-- issuance can be revoked without those of another credential configuration
-- or another offer. handed_out is set when the batch is issued: an entry of
-- a request that failed, or that is still being issued, is not. Entries from
-- before this migration belong to no lineage and are revoked one by one or
-- by reference, as before.
ALTER TABLE status_entries ADD COLUMN lineage text NOT NULL DEFAULT '';
ALTER TABLE status_entries ADD COLUMN configuration text NOT NULL DEFAULT '';
ALTER TABLE status_entries ADD COLUMN batch text NOT NULL DEFAULT '';
ALTER TABLE status_entries ADD COLUMN handed_out boolean NOT NULL DEFAULT false;
CREATE INDEX status_entries_lineage ON status_entries (lineage, configuration) WHERE lineage <> '';
