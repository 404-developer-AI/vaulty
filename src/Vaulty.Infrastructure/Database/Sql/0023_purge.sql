-- Nothing stays behind in the database. Once a deleted tenant holds nothing in storage any more, every row of it goes,
-- except the audit log and the tenant row itself, which stays as the minimal record that the tenant existed and when and
-- by whom it was deleted. Once the backup data of a protected object was deleted on request, the rows of its deleted
-- snapshots go too. Afterwards garbage collection gives the space back, outside busy hours.

ALTER TABLE vaulty.tenants
    ADD COLUMN purged_at                   timestamptz,
    ADD COLUMN space_reclaim_requested_at  timestamptz;

-- Garbage collection clears the reclaim request once it has given the space back.
GRANT UPDATE (space_reclaim_requested_at) ON vaulty.tenants TO vaulty_gc;

-- The keys of a deleted tenant may also be destroyed once nothing of its backup data is left: no stored pack and no
-- snapshot that could still be read. On a vault the vault's release is needed as before; with other storage the backup
-- data ends with its retention and its lock, and then the keys go too.
CREATE OR REPLACE FUNCTION vaulty.shred_tenant_keys(p_tenant uuid) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, vaulty AS $$
DECLARE
    removed integer;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM vaulty.tenants t
                    WHERE t.id = p_tenant AND t.organization_id = vaulty.current_organization_id()
                      AND t.state = 'deleted' AND NOT t.legal_hold
                      AND NOT EXISTS (SELECT 1 FROM vaulty.protected_objects o WHERE o.tenant_id = t.id AND o.legal_hold)
                      AND (t.deletion_released_at IS NOT NULL
                           OR (NOT EXISTS (SELECT 1 FROM vaulty.packs p WHERE p.tenant_id = t.id AND p.state <> 'deleted')
                               AND NOT EXISTS (SELECT 1 FROM vaulty.snapshots s
                                                WHERE s.tenant_id = t.id AND s.state IN ('staged', 'committed', 'partial'))))) THEN
        RAISE EXCEPTION 'tenant % is not released for shredding', p_tenant USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM vaulty.tenant_keys WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS removed = ROW_COUNT;
    UPDATE vaulty.tenants SET keys_shredded_at = coalesce(keys_shredded_at, now()) WHERE id = p_tenant;
    RETURN removed;
END $$;

REVOKE ALL ON FUNCTION vaulty.shred_tenant_keys(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vaulty.shred_tenant_keys(uuid) TO vaulty_gc;

-- Removes the rows of a deleted tenant whose keys are destroyed. Items and chunk index rows go in batches of p_batch per
-- call, so no call holds a long transaction; the call that finds them gone removes everything else, scrubs the tenant row
-- down to its minimal record and returns finished = true. Calling it again after that changes nothing. It runs as its
-- owner, checks the caller's organization itself, and refuses a tenant on legal hold or with a job still running.
CREATE FUNCTION vaulty.purge_tenant_rows(p_tenant uuid, p_batch integer)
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

REVOKE ALL ON FUNCTION vaulty.purge_tenant_rows(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vaulty.purge_tenant_rows(uuid, integer) TO vaulty_gc;

-- Removes the rows of the snapshots of a protected object whose backup data was deleted on request: the snapshots that
-- began before the deletion and are expired or failed, their checkpoints, the restores and exports made from them, and
-- the finished jobs, resolved alerts and sent events of the object from before the deletion. The object itself stays: it
-- may be backed up again, or stay excluded. Returns the number of rows removed.
CREATE FUNCTION vaulty.purge_object_rows(p_object uuid) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, vaulty AS $$
DECLARE
    o vaulty.protected_objects%ROWTYPE;
    gone uuid[];
    n bigint;
    total bigint := 0;
BEGIN
    SELECT * INTO o FROM vaulty.protected_objects WHERE id = p_object AND organization_id = vaulty.current_organization_id() FOR UPDATE;
    IF NOT FOUND OR o.data_deleted_at IS NULL OR o.legal_hold
       OR EXISTS (SELECT 1 FROM vaulty.tenants t WHERE t.id = o.tenant_id AND t.legal_hold) THEN
        RAISE EXCEPTION 'the rows of protected object % cannot be purged', p_object USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT coalesce(array_agg(s.id), '{}') INTO gone FROM vaulty.snapshots s
     WHERE s.protected_object_id = p_object AND s.state IN ('expired', 'failed') AND s.started_at <= o.data_deleted_at;

    DELETE FROM vaulty.webhook_deliveries d USING vaulty.notification_events e
     WHERE d.event_id = e.id AND e.protected_object_id = p_object AND e.created_at <= o.data_deleted_at AND e.dispatched_at IS NOT NULL;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.notification_events
     WHERE protected_object_id = p_object AND created_at <= o.data_deleted_at AND dispatched_at IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM vaulty.webhook_deliveries d WHERE d.event_id = notification_events.id);
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.exports x USING vaulty.restores r
     WHERE x.restore_id = r.id AND r.protected_object_id = p_object AND r.snapshot_id = ANY (gone) AND r.state NOT IN ('planning', 'running', 'paused');
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.restore_items x USING vaulty.restores r
     WHERE x.restore_id = r.id AND r.protected_object_id = p_object AND r.snapshot_id = ANY (gone) AND r.state NOT IN ('planning', 'running', 'paused');
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.restores
     WHERE protected_object_id = p_object AND snapshot_id = ANY (gone) AND state NOT IN ('planning', 'running', 'paused');
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.folder_checkpoints WHERE snapshot_id = ANY (gone);
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.pending_removals WHERE snapshot_id = ANY (gone);
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.jobs
     WHERE protected_object_id = p_object AND created_at <= o.data_deleted_at AND state NOT IN ('queued', 'running');
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    DELETE FROM vaulty.alerts
     WHERE protected_object_id = p_object AND created_at <= o.data_deleted_at AND resolved_at IS NOT NULL;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    -- A snapshot a restore still runs from stays until that restore has finished.
    DELETE FROM vaulty.snapshots s WHERE s.id = ANY (gone)
       AND NOT EXISTS (SELECT 1 FROM vaulty.restores r WHERE r.snapshot_id = s.id);
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

    IF total > 0 THEN
        UPDATE vaulty.tenants SET space_reclaim_requested_at = coalesce(space_reclaim_requested_at, now()) WHERE id = o.tenant_id;
    END IF;
    RETURN total;
END $$;

REVOKE ALL ON FUNCTION vaulty.purge_object_rows(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vaulty.purge_object_rows(uuid) TO vaulty_gc;

-- Orphans: rows that point at a tenant that no longer exists or was purged, or at a protected object that no longer
-- exists, in every table of the schema with a tenant_id or protected_object_id column (new tables are covered without a
-- change here). Identifiers and counts only. Distinct values are read with a skip scan over an index where one leads
-- with the column, so the check stays cheap on large tables.
CREATE FUNCTION vaulty.find_orphans()
    RETURNS TABLE (organization_id uuid, table_name text, column_name text, orphan_rows bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, vaulty AS $$
DECLARE
    r record;
    col text;
    indexed boolean;
    candidates uuid[];
    orphans uuid[];
    org_expr text;
BEGIN
    FOR r IN SELECT c.oid, c.relname::text AS relname,
                    EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'organization_id' AND NOT a.attisdropped) AS has_org
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'vaulty' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
              ORDER BY c.relname LOOP
        FOREACH col IN ARRAY ARRAY['tenant_id', 'protected_object_id'] LOOP
            CONTINUE WHEN NOT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = r.oid AND a.attname = col AND NOT a.attisdropped);
            CONTINUE WHEN (r.relname = 'tenants' AND col = 'tenant_id') OR (r.relname = 'protected_objects' AND col = 'protected_object_id');
            indexed := EXISTS (SELECT 1 FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                                WHERE i.indrelid = r.oid AND a.attname = col);
            IF indexed THEN
                EXECUTE format(
                    'WITH RECURSIVE s(v) AS ('
                    '  (SELECT %1$I FROM vaulty.%2$I WHERE %1$I IS NOT NULL ORDER BY %1$I LIMIT 1)'
                    '  UNION ALL'
                    '  SELECT (SELECT x.%1$I FROM vaulty.%2$I x WHERE x.%1$I > s.v ORDER BY x.%1$I LIMIT 1) FROM s WHERE s.v IS NOT NULL)'
                    ' SELECT coalesce(array_agg(v), ''{}'') FROM s WHERE v IS NOT NULL', col, r.relname) INTO candidates;
            ELSE
                EXECUTE format('SELECT coalesce(array_agg(DISTINCT %1$I), ''{}'') FROM vaulty.%2$I WHERE %1$I IS NOT NULL', col, r.relname)
                    INTO candidates;
            END IF;
            IF col = 'tenant_id' THEN
                SELECT coalesce(array_agg(v), '{}') INTO orphans FROM unnest(candidates) v
                 WHERE NOT EXISTS (SELECT 1 FROM vaulty.tenants t WHERE t.id = v AND t.purged_at IS NULL);
            ELSE
                SELECT coalesce(array_agg(v), '{}') INTO orphans FROM unnest(candidates) v
                 WHERE NOT EXISTS (SELECT 1 FROM vaulty.protected_objects o WHERE o.id = v);
            END IF;
            CONTINUE WHEN cardinality(orphans) = 0;
            org_expr := CASE WHEN r.has_org THEN 'x.organization_id' ELSE 'NULL::uuid' END;
            RETURN QUERY EXECUTE format('SELECT %1$s, %2$L::text, %3$L::text, count(*) FROM vaulty.%2$I x WHERE x.%3$I = ANY ($1) GROUP BY 1',
                org_expr, r.relname, col) USING orphans;
        END LOOP;
    END LOOP;
END $$;

REVOKE ALL ON FUNCTION vaulty.find_orphans() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vaulty.find_orphans() TO vaulty_api, vaulty_gc;

-- Giving space back: garbage collection may vacuum and reindex the tables a purge empties (MAINTAIN, PostgreSQL 17), and
-- nothing more; it still cannot read or change a partition directly.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['items', 'chunk_index', 'snapshots', 'packs', 'jobs', 'alerts', 'restores', 'restore_items', 'exports',
                             'folder_checkpoints', 'pending_removals', 'item_failures', 'notification_events', 'webhook_deliveries',
                             'verification_runs', 'gc_runs', 'graph_usage_hourly', 'policies', 'protected_objects', 'tenant_keys',
                             'key_tombstones', 'secrets'] LOOP
        EXECUTE format('GRANT MAINTAIN ON vaulty.%I TO vaulty_gc', t);
    END LOOP;
    FOR t IN SELECT c.relname FROM pg_class c JOIN pg_inherits i ON i.inhrelid = c.oid
              WHERE i.inhparent IN ('vaulty.items'::regclass, 'vaulty.chunk_index'::regclass) LOOP
        EXECUTE format('GRANT MAINTAIN ON vaulty.%I TO vaulty_gc', t);
    END LOOP;
END $$;
