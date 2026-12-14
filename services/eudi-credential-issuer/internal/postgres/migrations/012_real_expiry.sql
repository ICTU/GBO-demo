-- The expiry in real time of what the issuer stamps by the demo's test
-- clock: sessions, access tokens and refresh tokens. A record has expired
-- once either expiry has passed, so a reset or a restart of the clock cannot
-- make it live longer than it was issued for. Existing rows take their
-- expiry; other pending authorizations keep the real time in both.
ALTER TABLE sessions ADD COLUMN real_expires_at timestamptz;
UPDATE sessions SET real_expires_at = expires_at;
ALTER TABLE sessions ALTER COLUMN real_expires_at SET NOT NULL;

ALTER TABLE access_tokens ADD COLUMN real_expires_at timestamptz;
UPDATE access_tokens SET real_expires_at = expires_at;
ALTER TABLE access_tokens ALTER COLUMN real_expires_at SET NOT NULL;

ALTER TABLE pending_authorizations ADD COLUMN real_expires_at timestamptz;
UPDATE pending_authorizations SET real_expires_at = expires_at;
ALTER TABLE pending_authorizations ALTER COLUMN real_expires_at SET NOT NULL;
