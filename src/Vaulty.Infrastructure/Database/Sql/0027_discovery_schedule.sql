-- Daily discovery. Every connected tenant is searched for new mailboxes and drives once a day, without anyone pressing
-- Discover. This function names the tenants whose last discovery (by hand or scheduled) started before @since, the
-- longest waiting first, so the sweep spreads the tenants over the day. Only an addition: a rollback ignores it.

CREATE OR REPLACE FUNCTION vaulty.discovery_due_tenants(p_since timestamptz, p_limit integer)
    RETURNS TABLE (organization_id uuid, tenant_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, vaulty
AS $$
    SELECT t.organization_id, t.id
      FROM vaulty.tenants t
      LEFT JOIN LATERAL (SELECT max(j.created_at) AS last_at FROM vaulty.jobs j
                          WHERE j.tenant_id = t.id AND j.kind = 'discovery') d ON true
     WHERE t.state = 'active' AND t.client_id IS NOT NULL AND t.consent_state = 'granted'
       AND (d.last_at IS NULL OR d.last_at < p_since)
     ORDER BY d.last_at NULLS FIRST, t.id
     LIMIT p_limit
$$;
REVOKE ALL ON FUNCTION vaulty.discovery_due_tenants(timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vaulty.discovery_due_tenants(timestamptz, integer) TO vaulty_worker;

-- The last discovery of a tenant, found without reading its backup jobs.
CREATE INDEX IF NOT EXISTS ix_jobs_discovery ON vaulty.jobs (tenant_id, created_at DESC) WHERE kind = 'discovery';
