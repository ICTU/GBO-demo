-- The expiry in real time of what the issuer stamps by the demo's test
-- clock: sessions, access tokens and refresh tokens. A record has expired
-- once either expiry has passed, so a reset or a restart of the clock cannot
-- make it live longer than it was issued for. The column may stay empty: an
-- issuer from before it, after a rollback, does not write it, and an empty
-- one reads as expires_at.
ALTER TABLE sessions ADD COLUMN real_expires_at timestamptz;
ALTER TABLE access_tokens ADD COLUMN real_expires_at timestamptz;
ALTER TABLE pending_authorizations ADD COLUMN real_expires_at timestamptz;
