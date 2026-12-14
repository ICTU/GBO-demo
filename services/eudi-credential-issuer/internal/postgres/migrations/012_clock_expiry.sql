-- The expiry by the demo's test clock of sessions, access tokens and refresh
-- tokens. expires_at keeps their expiry in real time, which an issuer from
-- before the test clock reads and writes, so a rollback needs no database
-- change. A record has expired once either expiry has passed. The column is
-- empty in rows such an issuer wrote, and then reads as expires_at.
ALTER TABLE sessions ADD COLUMN clock_expires_at timestamptz;
ALTER TABLE access_tokens ADD COLUMN clock_expires_at timestamptz;
ALTER TABLE pending_authorizations ADD COLUMN clock_expires_at timestamptz;
