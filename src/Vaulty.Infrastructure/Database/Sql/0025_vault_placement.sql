-- Several vaults: every tenant lives entirely on one vault. Vaulty keeps which one here, as a cache: each vault keeps
-- its own list of the tenants it holds and refuses every request for another tenant, so a changed row here leads to a
-- refusal and an alarm, never to data written to the wrong vault or to data lost. Only additions: a rollback to the
-- previous version keeps working (it ignores this table).

CREATE TABLE vaulty.vault_placements (
    organization_id  uuid NOT NULL,
    tenant_id        uuid NOT NULL PRIMARY KEY,
    vault_id         uuid NOT NULL,
    placed_at        timestamptz NOT NULL DEFAULT now(),
    -- new-tenant: chosen by the placement rules; found-on-vault: taken from the vault that holds the tenant.
    reason           text NOT NULL CHECK (reason IN ('new-tenant', 'found-on-vault')),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES vaulty.tenants (organization_id, id)
);
CREATE INDEX ix_vault_placements_vault ON vaulty.vault_placements (vault_id);

ALTER TABLE vaulty.vault_placements ENABLE ROW LEVEL SECURITY;
CREATE POLICY organization_isolation ON vaulty.vault_placements USING (organization_id = vaulty.current_organization_id())
    WITH CHECK (organization_id = vaulty.current_organization_id());
CREATE POLICY user_scope ON vaulty.vault_placements AS RESTRICTIVE
    USING (NOT (SELECT vaulty.scope_restricted()) OR tenant_id = ANY ((SELECT vaulty.scope_list('vaulty.scope_tenants'))::uuid[]))
    WITH CHECK (NOT (SELECT vaulty.scope_restricted()) OR tenant_id = ANY ((SELECT vaulty.scope_list('vaulty.scope_tenants'))::uuid[]));
REVOKE ALL ON vaulty.vault_placements FROM PUBLIC, vaulty_api, vaulty_worker, vaulty_gc;
GRANT SELECT, INSERT, UPDATE ON vaulty.vault_placements TO vaulty_api, vaulty_worker;
-- Repairing the list in the portal removes the row of a tenant without data that its vault does not hold.
GRANT DELETE ON vaulty.vault_placements TO vaulty_api;
GRANT SELECT ON vaulty.vault_placements TO vaulty_gc;

-- Purging a tenant's rows also removes its placement (otherwise unchanged from 0023).
CREATE OR REPLACE FUNCTION vaulty.purge_tenant_rows(p_tenant uuid, p_batch integer)
    RETURNS TABLE (deleted bigint, finished boolean)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, vaulty AS $$
DECLARE
    t vaulty.tenants%ROWTYPE;
    n bigint;
    total bigint := 0;
BEGIN
    SELECT * INTO t FROM vaulty.tenants WHERE id = p_tenant AND organization_id = vaulty.current_organization_id() FOR UPDATE;
    IF NOT FOUND OR t.state <> 'deleted' OR t.keys_shredded_at IS NULL OR t.legal_hold
       OR EXISTS (SELECT 1 FROM vaulty.protected_objects o WHERE o.tenant_id = p_tenant AND o.legal_hold) THEN
        RAISE EXCEPTION 'tenant % cannot be purged', p_tenant USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF t.purged_at IS NOT NULL THEN
        RETURN QUERY SELECT 0::bigint, false;
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM vaulty.jobs j WHERE j.tenant_id = p_tenant AND j.state IN ('queued', 'running')) THEN
        RAISE EXCEPTION 'a job of tenant % is still running', p_tenant USING ERRCODE = 'object_in_use';
    END IF;

    -- The batch by row position: a TID scan, whatever the statistics say. Matching the batch by id can be planned as a
    -- scan of the whole partition per batch while its statistics are stale, as they are right after a large backup. The
    -- tenant is deleted and nothing else writes its rows, so their positions stay put within the call.
    DELETE FROM vaulty.items WHERE tenant_id = p_tenant
       AND ctid = ANY (ARRAY(SELECT i.ctid FROM vaulty.items i WHERE i.tenant_id = p_tenant LIMIT greatest(p_batch, 1)));
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n > 0 THEN
        RETURN QUERY SELECT n, false;
        RETURN;
    END IF;
    DELETE FROM vaulty.chunk_index WHERE tenant_id = p_tenant
       AND ctid = ANY (ARRAY(SELECT c.ctid FROM vaulty.chunk_index c WHERE c.tenant_id = p_tenant LIMIT greatest(p_batch, 1)));
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n > 0 THEN
        RETURN QUERY SELECT n, false;
        RETURN;
    END IF;

    DELETE FROM vaulty.webhook_deliveries d USING vaulty.notification_events e WHERE d.event_id = e.id AND e.tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.notification_events WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.exports x USING vaulty.restores r WHERE x.restore_id = r.id AND r.tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.restore_items x USING vaulty.restores r WHERE x.restore_id = r.id AND r.tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.restores WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.folder_checkpoints WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.pending_removals WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.item_failures WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.snapshots WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.policies WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.key_tombstones WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.alerts WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.jobs WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.verification_runs WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.gc_runs WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.graph_usage_hourly WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.packs WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.vault_placements WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.protected_objects WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.tenant_keys WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.user_group_rules WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    -- The certificates of the tenant's app registration.
    DELETE FROM vaulty.secrets WHERE name IN (t.certificate_secret_name, t.next_certificate_secret_name);
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

    -- The minimal record: who the tenant was, when and by whom it was deleted. Nothing to connect or decrypt with.
    UPDATE vaulty.tenants
       SET purged_at = now(), space_reclaim_requested_at = now(),
           client_id = NULL, application_object_id = NULL,
           certificate_secret_name = NULL, certificate_thumbprint = NULL, certificate_expires_at = NULL, certificate_key_id = NULL,
           next_certificate_secret_name = NULL, next_certificate_thumbprint = NULL, next_certificate_expires_at = NULL,
           next_certificate_key_id = NULL, granted_permissions = '[]', health = '{}', current_dek_version = NULL
     WHERE id = p_tenant;
    RETURN QUERY SELECT total, true;
END $$;
