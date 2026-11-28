-- Backup data of a protected object can be deleted on purpose, at once or from a chosen date, once its backups are
-- stopped. From that date every snapshot of the object ends, whatever its retention, and garbage collection removes what
-- no other snapshot still needs. With immutable storage the date is never before the Object Lock of the object's
-- snapshots ends; with deletable storage (a backup bucket without Object Lock) it can be today.
ALTER TABLE vaulty.protected_objects
    ADD COLUMN data_deletion_at            timestamptz,
    ADD COLUMN data_deletion_requested_at  timestamptz,
    ADD COLUMN data_deletion_requested_by  uuid,
    ADD COLUMN data_deleted_at             timestamptz;

CREATE INDEX ix_protected_objects_data_deletion ON vaulty.protected_objects (tenant_id)
    WHERE data_deletion_at IS NOT NULL AND data_deleted_at IS NULL;

-- Garbage collection records the deletion and resets the object, so a later backup starts from scratch. It gets only these
-- columns, and may remove the failure records of a deleted object.
GRANT UPDATE (data_deleted_at, delta_state, last_snapshot_id) ON vaulty.protected_objects TO vaulty_gc;
GRANT SELECT, DELETE ON vaulty.item_failures TO vaulty_gc;

INSERT INTO vaulty.role_permissions (organization_id, role_id, permission)
SELECT r.organization_id, r.id, 'backupdata.delete' FROM vaulty.roles r
 WHERE r.built_in AND r.name = 'Organization admin'
ON CONFLICT DO NOTHING;
