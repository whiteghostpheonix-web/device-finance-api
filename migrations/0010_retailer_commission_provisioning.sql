-- Retailer commissions remain estimated until the device completes DPC enrollment.
ALTER TABLE retailer_device_commissions ADD COLUMN provisioned_at TEXT;

-- Preserve commissions for devices that were already successfully enrolled before this gate.
UPDATE retailer_device_commissions
SET provisioned_at = COALESCE(created_at, CURRENT_TIMESTAMP)
WHERE provisioned_at IS NULL
  AND EXISTS (
    SELECT 1 FROM devices d
    WHERE d.imei = retailer_device_commissions.device_imei
      AND d.org_id = retailer_device_commissions.org_id
      AND d.enrollment_status = 'enrolled'
  );

CREATE INDEX IF NOT EXISTS idx_retailer_commission_provisioned
ON retailer_device_commissions(retailer_email, org_id, provisioned_at);
