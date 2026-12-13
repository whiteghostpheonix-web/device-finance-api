-- Enforce immutable customer, guarantor and verified retailer KYC at the D1 layer.
-- A super-admin amendment creates short-lived, single-use authorizations before updating records.
CREATE TABLE IF NOT EXISTS kyc_amendment_authorizations (
  id TEXT PRIMARY KEY,
  table_name TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_kyc_amendment_authorizations_lookup
  ON kyc_amendment_authorizations(table_name, entity_id, org_id, used_at, expires_at);

CREATE TRIGGER IF NOT EXISTS trg_customers_kyc_lock
BEFORE UPDATE OF full_name, phone, nin, dob, address, photo_url, photo_with_reseller_url,
  device_photo_url, id_front_url, id_back_url, occupation, monthly_income
ON customers
WHEN EXISTS (
  SELECT 1 FROM devices d
  WHERE d.imei=OLD.imei AND d.org_id=OLD.org_id AND d.enrollment_status='enrolled'
)
AND NOT EXISTS (
  SELECT 1 FROM kyc_amendment_authorizations a
  WHERE a.table_name='customers' AND a.entity_id=CAST(OLD.imei AS TEXT)
    AND a.org_id=OLD.org_id AND a.used_at IS NULL AND a.expires_at>CURRENT_TIMESTAMP
)
BEGIN
  SELECT RAISE(ABORT, 'Customer KYC is locked after DPC provisioning; an authorized amendment is required');
END;

CREATE TRIGGER IF NOT EXISTS trg_customers_kyc_lock_consume
AFTER UPDATE OF full_name, phone, nin, dob, address, photo_url, photo_with_reseller_url,
  device_photo_url, id_front_url, id_back_url, occupation, monthly_income
ON customers
WHEN EXISTS (
  SELECT 1 FROM devices d
  WHERE d.imei=OLD.imei AND d.org_id=OLD.org_id AND d.enrollment_status='enrolled'
)
BEGIN
  UPDATE kyc_amendment_authorizations SET used_at=CURRENT_TIMESTAMP
  WHERE id=(
    SELECT id FROM kyc_amendment_authorizations
    WHERE table_name='customers' AND entity_id=CAST(OLD.imei AS TEXT)
      AND org_id=OLD.org_id AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP
    ORDER BY rowid DESC LIMIT 1
  );
END;

CREATE TRIGGER IF NOT EXISTS trg_devices_kyc_lock
BEFORE UPDATE OF customer_name, customer_phone, nin, guarantor1_name, guarantor1_phone,
  guarantor1_nin, guarantor2_name, guarantor2_phone, guarantor2_nin
ON devices
WHEN OLD.enrollment_status='enrolled'
AND NOT EXISTS (
  SELECT 1 FROM kyc_amendment_authorizations a
  WHERE a.table_name='devices' AND a.entity_id=CAST(OLD.imei AS TEXT)
    AND a.org_id=OLD.org_id AND a.used_at IS NULL AND a.expires_at>CURRENT_TIMESTAMP
)
BEGIN
  SELECT RAISE(ABORT, 'Device KYC fields are locked after DPC provisioning; an authorized amendment is required');
END;

CREATE TRIGGER IF NOT EXISTS trg_devices_kyc_lock_consume
AFTER UPDATE OF customer_name, customer_phone, nin, guarantor1_name, guarantor1_phone,
  guarantor1_nin, guarantor2_name, guarantor2_phone, guarantor2_nin
ON devices
WHEN OLD.enrollment_status='enrolled'
BEGIN
  UPDATE kyc_amendment_authorizations SET used_at=CURRENT_TIMESTAMP
  WHERE id=(
    SELECT id FROM kyc_amendment_authorizations
    WHERE table_name='devices' AND entity_id=CAST(OLD.imei AS TEXT)
      AND org_id=OLD.org_id AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP
    ORDER BY rowid DESC LIMIT 1
  );
END;

CREATE TRIGGER IF NOT EXISTS trg_guarantors_kyc_lock
BEFORE UPDATE OF full_name, phone, nin, relationship, address, occupation, photo_url, id_front_url
ON guarantors
WHEN EXISTS (
  SELECT 1 FROM devices d
  WHERE d.imei=OLD.customer_imei AND d.org_id=OLD.org_id AND d.enrollment_status='enrolled'
)
AND NOT EXISTS (
  SELECT 1 FROM kyc_amendment_authorizations a
  WHERE a.table_name='guarantors' AND a.entity_id=CAST(OLD.id AS TEXT)
    AND a.org_id=OLD.org_id AND a.used_at IS NULL AND a.expires_at>CURRENT_TIMESTAMP
)
BEGIN
  SELECT RAISE(ABORT, 'Guarantor KYC is locked after DPC provisioning; an authorized amendment is required');
END;

CREATE TRIGGER IF NOT EXISTS trg_guarantors_kyc_lock_consume
AFTER UPDATE OF full_name, phone, nin, relationship, address, occupation, photo_url, id_front_url
ON guarantors
WHEN EXISTS (
  SELECT 1 FROM devices d
  WHERE d.imei=OLD.customer_imei AND d.org_id=OLD.org_id AND d.enrollment_status='enrolled'
)
BEGIN
  UPDATE kyc_amendment_authorizations SET used_at=CURRENT_TIMESTAMP
  WHERE id=(
    SELECT id FROM kyc_amendment_authorizations
    WHERE table_name='guarantors' AND entity_id=CAST(OLD.id AS TEXT)
      AND org_id=OLD.org_id AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP
    ORDER BY rowid DESC LIMIT 1
  );
END;

CREATE TRIGGER IF NOT EXISTS trg_resellers_kyc_lock
BEFORE UPDATE OF name, phone, region, address, nin, id_front_url, id_back_url, occupation
ON resellers
WHEN OLD.nin_verified=1
AND NOT EXISTS (
  SELECT 1 FROM kyc_amendment_authorizations a
  WHERE a.table_name='resellers' AND a.entity_id=lower(OLD.email)
    AND a.org_id=OLD.org_id AND a.used_at IS NULL AND a.expires_at>CURRENT_TIMESTAMP
)
BEGIN
  SELECT RAISE(ABORT, 'Verified retailer KYC is locked; an authorized amendment is required');
END;

CREATE TRIGGER IF NOT EXISTS trg_resellers_kyc_lock_consume
AFTER UPDATE OF name, phone, region, address, nin, id_front_url, id_back_url, occupation
ON resellers
WHEN OLD.nin_verified=1
BEGIN
  UPDATE kyc_amendment_authorizations SET used_at=CURRENT_TIMESTAMP
  WHERE id=(
    SELECT id FROM kyc_amendment_authorizations
    WHERE table_name='resellers' AND entity_id=lower(OLD.email)
      AND org_id=OLD.org_id AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP
    ORDER BY rowid DESC LIMIT 1
  );
END;

CREATE TRIGGER IF NOT EXISTS trg_customers_kyc_delete_lock
BEFORE DELETE ON customers
WHEN EXISTS (
  SELECT 1 FROM devices d
  WHERE d.imei=OLD.imei AND d.org_id=OLD.org_id AND d.enrollment_status='enrolled'
)
BEGIN
  SELECT RAISE(ABORT, 'Customer KYC cannot be deleted after DPC provisioning');
END;

CREATE TRIGGER IF NOT EXISTS trg_guarantors_kyc_delete_lock
BEFORE DELETE ON guarantors
WHEN EXISTS (
  SELECT 1 FROM devices d
  WHERE d.imei=OLD.customer_imei AND d.org_id=OLD.org_id AND d.enrollment_status='enrolled'
)
BEGIN
  SELECT RAISE(ABORT, 'Guarantor KYC cannot be deleted after DPC provisioning');
END;

CREATE TRIGGER IF NOT EXISTS trg_resellers_kyc_delete_lock
BEFORE DELETE ON resellers
WHEN OLD.nin_verified=1
BEGIN
  SELECT RAISE(ABORT, 'Verified retailer KYC cannot be deleted');
END;
