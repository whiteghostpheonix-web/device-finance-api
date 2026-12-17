-- Pending collection uniqueness must be tenant-scoped, not global across organizations.
DROP INDEX IF EXISTS idx_rohopay_one_pending_device;
CREATE UNIQUE INDEX IF NOT EXISTS idx_rohopay_one_pending_device_org
ON transactions(org_id, device_imei)
WHERE provider = 'rohopay' AND status IN ('pending', 'processing');
