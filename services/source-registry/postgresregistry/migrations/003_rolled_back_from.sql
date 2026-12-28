-- An operator's rollback: the release that was put aside, and the one that was
-- chosen instead. Promotion of the former leaves the choice alone; promotion of
-- any other release ends the rollback. NULL means there is no rollback.
--
-- Whether a release already exists cannot tell the two apart: a source that
-- drops out and returns unchanged gives an existing release as well.
--
-- The rollback holds only while rolled_back_to is the active release. An
-- earlier version of the reconciler moves the pointer without these columns.
ALTER TABLE active_source_release
    ADD COLUMN rolled_back_from text REFERENCES source_releases(release_id) ON DELETE SET NULL,
    ADD COLUMN rolled_back_to text;
