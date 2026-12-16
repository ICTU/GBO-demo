-- The wallet provider's status of the Wallet Instance (client_status in the
-- WIA) that an access token was issued under, when the issuer checked it:
-- the PID copies issued under the token depend on it. Empty for other
-- tokens and for tokens from before this migration.
ALTER TABLE access_tokens ADD COLUMN wia_status_uri text NOT NULL DEFAULT '';
ALTER TABLE access_tokens ADD COLUMN wia_status_idx integer NOT NULL DEFAULT 0;
ALTER TABLE access_tokens ADD COLUMN wia_status_until timestamptz;

-- The PID copies the issuer checks again: each copy's own status entry,
-- and the entries of the Wallet Instance and the key storage it depends
-- on (an empty uri for none). A row goes when the copy is revoked or has
-- expired.
CREATE TABLE wallet_checks (
	list text NOT NULL,
	idx integer NOT NULL,
	provider text NOT NULL,
	profile text NOT NULL,
	session_id text NOT NULL,
	configuration text NOT NULL,
	expires_at timestamptz NOT NULL,
	wia_status_uri text NOT NULL DEFAULT '',
	wia_status_idx integer NOT NULL DEFAULT 0,
	wia_status_until timestamptz,
	ka_status_uri text NOT NULL DEFAULT '',
	ka_status_idx integer NOT NULL DEFAULT 0,
	ka_status_until timestamptz,
	checked_at timestamptz NOT NULL,
	PRIMARY KEY (list, idx)
);
CREATE INDEX wallet_checks_due ON wallet_checks (checked_at);
