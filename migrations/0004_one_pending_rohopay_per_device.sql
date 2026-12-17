-- Prevent concurrent collection requests from creating multiple live prompts for one device.
CREATE UNIQUE INDEX IF NOT EXISTS idx_rohopay_one_pending_device
ON transactions(device_imei)
WHERE provider = 'rohopay' AND status IN ('pending', 'processing');
