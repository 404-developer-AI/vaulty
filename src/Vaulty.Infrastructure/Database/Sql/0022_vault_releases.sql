-- With a vault, deleting the backup data of a protected object and letting a tenant leave are releases on the vault: the
-- vault keeps its own waiting period, which Vaulty cannot shorten. Vaulty remembers the vault's release, so it can cancel
-- it and follow it.
ALTER TABLE vaulty.protected_objects
    ADD COLUMN data_deletion_release_id  bigint;

ALTER TABLE vaulty.tenants
    ADD COLUMN deletion_release_id   bigint,
    ADD COLUMN deletion_effective_at timestamptz,
    ADD COLUMN deletion_released_at  timestamptz,
    ADD COLUMN keys_shredded_at      timestamptz;

-- Garbage collection records that the vault released a leaving tenant (which then counts as deleted).
GRANT UPDATE (state, deletion_released_at) ON vaulty.tenants TO vaulty_gc;

-- Shredding removes the wrapped data keys of a tenant from the database. Garbage collection may not delete keys itself:
-- this function does it, only for a tenant that is deleted, was released by the vault and is not on legal hold, and
-- records when. It runs as its owner and checks the caller's organization itself (the owner is not bound by row-level
-- security). Returns the number of key versions removed.
CREATE FUNCTION vaulty.shred_tenant_keys(p_tenant uuid) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, vaulty AS $$
DECLARE
    removed integer;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM vaulty.tenants t
                    WHERE t.id = p_tenant AND t.organization_id = vaulty.current_organization_id()
                      AND t.state = 'deleted' AND t.deletion_released_at IS NOT NULL AND NOT t.legal_hold
                      AND NOT EXISTS (SELECT 1 FROM vaulty.protected_objects o WHERE o.tenant_id = t.id AND o.legal_hold)) THEN
        RAISE EXCEPTION 'tenant % is not released for shredding', p_tenant USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM vaulty.tenant_keys WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS removed = ROW_COUNT;
    UPDATE vaulty.tenants SET keys_shredded_at = coalesce(keys_shredded_at, now()) WHERE id = p_tenant;
    RETURN removed;
END $$;

REVOKE ALL ON FUNCTION vaulty.shred_tenant_keys(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vaulty.shred_tenant_keys(uuid) TO vaulty_gc;
