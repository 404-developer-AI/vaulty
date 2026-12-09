-- Measurements of the disks of the Vaulty host, kept for the growth trend (one row per disk per hour, 90 days).
-- Host data, not organization data: no row-level security, and no tenant or customer in it.
CREATE TABLE vaulty.host_disk_samples (
    host        text NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
    disk        text NOT NULL CHECK (disk IN ('system', 'postgresql', 'staging')),
    measured_at timestamptz NOT NULL,
    total_bytes bigint NOT NULL CHECK (total_bytes > 0),
    used_bytes  bigint NOT NULL CHECK (used_bytes >= 0),
    PRIMARY KEY (host, disk, measured_at)
);
REVOKE ALL ON vaulty.host_disk_samples FROM PUBLIC, vaulty_api, vaulty_worker, vaulty_gc;
GRANT SELECT, INSERT, DELETE ON vaulty.host_disk_samples TO vaulty_worker;
GRANT SELECT ON vaulty.host_disk_samples TO vaulty_api;
