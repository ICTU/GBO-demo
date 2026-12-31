-- What a refresh token needs to have a credential issued again: the source
-- request, sealed, per credential configuration of a lineage. The request is
-- wiped when the refresh token expires, and the row goes two days later. ended
-- is set when the source has no data any more; the row then stays, without its
-- request, so that a re-issuance under way does not complete after all.
-- handed_out is set when the wallet gets copies: a short-lived credential has
-- no status list entry that tells so.
CREATE TABLE renewals (
    lineage text NOT NULL,
    configuration text NOT NULL,
    request text NOT NULL,
    ended boolean NOT NULL DEFAULT false,
    handed_out boolean NOT NULL DEFAULT false,
    expires_at timestamptz NOT NULL,
    clock_expires_at timestamptz NOT NULL,
    PRIMARY KEY (lineage, configuration)
);

-- The issuer no longer keeps attribute values for a refresh token. Sessions
-- that were kept for one go within a day; an offer that is still open is not
-- affected. Their refresh tokens have no renewal, so they are refused, and
-- the wallet needs a new offer.
UPDATE sessions SET expires_at = least(expires_at, now() + interval '1 day');

-- Deferred issuances that are under way end: they were sealed in another
-- form. sessions.pending_source is no longer used.
DELETE FROM pending_authorizations WHERE kind IN ('subject', 'deferral');

-- The sessions of a lineage are updated together when it is issued again.
CREATE INDEX sessions_lineage ON sessions (lineage) WHERE lineage <> '';
