-- Device-scoped DPC enrollment and short-lived customer payment sessions.
ALTER TABLE devices ADD COLUMN enrollment_token_hash TEXT;
ALTER TABLE devices ADD COLUMN enrollment_expires_at TEXT;
CREATE TABLE IF NOT EXISTS dpc_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  device_imei TEXT NOT NULL REFERENCES devices(imei),
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_dpc_sessions_device_expiry ON dpc_sessions(device_imei, expires_at);
