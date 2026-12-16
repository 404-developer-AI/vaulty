-- Webhook routing. Per webhook: the format (Vaulty's signed JSON, Slack or Teams), the least severity it wants, and the
-- customers it is about (NULL: every customer, and the events about the platform and the vaults). Per event: its
-- severity, so a webhook for critical events only gets exactly those. Only additions with defaults: an older release
-- still reads and writes these tables after a rollback.

ALTER TABLE vaulty.webhooks
    ADD COLUMN format text NOT NULL DEFAULT 'json' CHECK (format IN ('json', 'slack', 'teams')),
    ADD COLUMN min_severity text NOT NULL DEFAULT 'info' CHECK (min_severity IN ('info', 'warning', 'critical')),
    ADD COLUMN customer_ids uuid[];

ALTER TABLE vaulty.notification_events
    ADD COLUMN severity text CHECK (severity IN ('info', 'warning', 'critical'));
