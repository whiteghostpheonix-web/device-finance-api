-- Additive compatibility for the existing Signal OTP admin accounts.
-- The admins, admin_otp_challenges and admin_sessions records are preserved.
ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'ADMIN';
ALTER TABLE admins ADD COLUMN org_id TEXT;
CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active', created_by TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS tenant_branding (
  org_id TEXT PRIMARY KEY, brand_name TEXT NOT NULL, logo_url TEXT,
  primary_color TEXT NOT NULL DEFAULT '#2563eb', support_phone TEXT,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO organizations (id,name,slug,status)
  VALUES ('org-signal-electronics','Signal Electronics','signal-electronics','active');
INSERT OR IGNORE INTO tenant_branding (org_id,brand_name,primary_color)
  VALUES ('org-signal-electronics','Signal Electronics','#2563eb');
UPDATE admins SET role='SUPER_ADMIN', org_id=NULL WHERE email='whiteghostpheonix@gmail.com';
UPDATE admins SET role='ADMIN', org_id='org-signal-electronics' WHERE email='signalselector@gmail.com';
