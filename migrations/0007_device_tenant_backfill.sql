-- Complete tenant assignment for legacy device and audit records missed by 0006.
UPDATE devices
SET org_id = 'org-signal-electronics'
WHERE org_id IS NULL;

UPDATE audit_log
SET org_id = 'org-signal-electronics'
WHERE org_id IS NULL;
