-- Moving between vaults. A tenant, or one protected object of it, moves from one vault to another; the receiving vault
-- checks everything and signs a receipt before the first vault lets go. Vaulty keeps here which moves it started, where
-- a protected object lives when it is not on its tenant's vault, and the chunk index of such a vault. Only additions: a
-- rollback to the previous version keeps working (it ignores these tables, and a vault refuses a write for an object
-- that moved away, so nothing lands on the wrong vault).

ALTER TABLE vaulty.vault_placements DROP CONSTRAINT IF EXISTS vault_placements_reason_check;
ALTER TABLE vaulty.vault_placements ADD CONSTRAINT vault_placements_reason_check
    CHECK (reason IN ('new-tenant', 'found-on-vault', 'moved'));

-- A protected object that lives on another vault than its tenant (the tenant is split over several vaults).
CREATE TABLE vaulty.vault_object_placements (
    organization_id      uuid NOT NULL,
    tenant_id            uuid NOT NULL,
    protected_object_id  uuid NOT NULL PRIMARY KEY REFERENCES vaulty.protected_objects (id) ON DELETE CASCADE,
    vault_id             uuid NOT NULL,
    placed_at            timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, tenant_id) REFERENCES vaulty.tenants (organization_id, id)
);
CREATE INDEX ix_vault_object_placements_tenant ON vaulty.vault_object_placements (tenant_id, vault_id);

-- The chunk index of a tenant on a vault other than its own: deduplication for the objects that live there stays on
-- that vault, so a snapshot never refers to a pack the vault does not hold. Rows go with their pack.
CREATE TABLE vaulty.vault_chunk_index (
    organization_id   uuid NOT NULL,
    tenant_id         uuid NOT NULL,
    vault_id          uuid NOT NULL,
    chunk_hash        bytea NOT NULL CHECK (length(chunk_hash) = 32),
    pack_id           uuid NOT NULL REFERENCES vaulty.packs (id) ON DELETE CASCADE,
    "offset"          bigint NOT NULL CHECK ("offset" >= 0),
    length            integer NOT NULL CHECK (length > 0),
    plaintext_length  integer NOT NULL CHECK (plaintext_length >= 0),
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, vault_id, chunk_hash)
);
CREATE INDEX ix_vault_chunk_index_pack ON vaulty.vault_chunk_index (pack_id);

-- Packs that left the tenant's own vault (a protected object that used them moved away and the first vault let go of
-- them). The tenant's own chunk index still names them, so reading finds them on the vault that holds them now, but a
-- backup on the tenant's own vault no longer deduplicates against them: it stores such a chunk again, and the index then
-- names the new pack.
CREATE TABLE vaulty.vault_moved_packs (
    organization_id  uuid NOT NULL,
    tenant_id        uuid NOT NULL,
    pack_id          uuid NOT NULL PRIMARY KEY REFERENCES vaulty.packs (id) ON DELETE CASCADE,
    vault_id         uuid NOT NULL,
    moved_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ix_vault_moved_packs_tenant ON vaulty.vault_moved_packs (tenant_id);

-- The moves Vaulty started: followed until both vaults report them done, then the first vault's copy is cleaned up.
-- Rows go with the tenant's placement (a purge removes it). Identifiers and counts only.
CREATE TABLE vaulty.vault_moves (
    id                   text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    organization_id      uuid NOT NULL,
    tenant_id            uuid NOT NULL REFERENCES vaulty.vault_placements (tenant_id) ON DELETE CASCADE,
    protected_object_id  uuid,
    from_vault           uuid NOT NULL,
    to_vault             uuid NOT NULL CHECK (to_vault <> from_vault),
    -- moving: under way on the vaults; moved: both vaults completed it and the placement follows; cleaned: the first
    -- vault's copy is removed; cancelled, failed: it ended without moving anything.
    status               text NOT NULL DEFAULT 'moving' CHECK (status IN ('moving', 'moved', 'cleaned', 'cancelled', 'failed')),
    started_at           timestamptz NOT NULL DEFAULT now(),
    started_by           text NOT NULL,
    moved_at             timestamptz,
    cleaned_at           timestamptz,
    objects              bigint NOT NULL DEFAULT 0,
    bytes                bigint NOT NULL DEFAULT 0,
    receipt_sha256       text,
    error                text,
    FOREIGN KEY (organization_id, tenant_id) REFERENCES vaulty.tenants (organization_id, id)
);
CREATE INDEX ix_vault_moves_tenant ON vaulty.vault_moves (tenant_id, status);
-- One move under way per tenant.
CREATE UNIQUE INDEX ux_vault_moves_active ON vaulty.vault_moves (tenant_id) WHERE status = 'moving';

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['vault_object_placements', 'vault_chunk_index', 'vault_moved_packs', 'vault_moves'] LOOP
        EXECUTE format('ALTER TABLE vaulty.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY organization_isolation ON vaulty.%I USING (organization_id = vaulty.current_organization_id())'
                       ' WITH CHECK (organization_id = vaulty.current_organization_id())', t);
        EXECUTE format('CREATE POLICY user_scope ON vaulty.%I AS RESTRICTIVE'
                       ' USING (NOT (SELECT vaulty.scope_restricted()) OR tenant_id = ANY ((SELECT vaulty.scope_list(''vaulty.scope_tenants''))::uuid[]))'
                       ' WITH CHECK (NOT (SELECT vaulty.scope_restricted()) OR tenant_id = ANY ((SELECT vaulty.scope_list(''vaulty.scope_tenants''))::uuid[]))', t);
        EXECUTE format('REVOKE ALL ON vaulty.%I FROM PUBLIC, vaulty_api, vaulty_worker, vaulty_gc', t);
    END LOOP;
END $$;

-- The portal starts moves; the worker follows them and moves the placement; garbage collection cleans up afterwards.
GRANT SELECT, INSERT, UPDATE ON vaulty.vault_moves TO vaulty_api, vaulty_worker;
GRANT SELECT, UPDATE ON vaulty.vault_moves TO vaulty_gc;
-- The placement of a protected object follows the vaults: a row goes when the object came back to its tenant's vault.
GRANT SELECT, INSERT, UPDATE, DELETE ON vaulty.vault_object_placements TO vaulty_api, vaulty_worker;
GRANT SELECT ON vaulty.vault_object_placements TO vaulty_gc;
GRANT SELECT, INSERT ON vaulty.vault_chunk_index TO vaulty_worker;
GRANT SELECT ON vaulty.vault_chunk_index TO vaulty_api;
-- Garbage collection counts the packs of every vault as live, and records the packs a first vault let go of after a move.
GRANT SELECT ON vaulty.vault_chunk_index TO vaulty_gc;
GRANT SELECT, INSERT ON vaulty.vault_moved_packs TO vaulty_gc;
GRANT SELECT ON vaulty.vault_moved_packs TO vaulty_api, vaulty_worker;
-- A backup on the tenant's own vault that stores a chunk again lets the index name the new pack instead of one that left.
GRANT UPDATE ON vaulty.chunk_index TO vaulty_worker;
