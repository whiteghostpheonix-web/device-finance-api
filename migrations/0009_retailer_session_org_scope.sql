-- Bind existing and future retailer sessions and OTP challenges to one organisation.
ALTER TABLE retailer_sessions ADD COLUMN org_id TEXT;
ALTER TABLE retailer_otp_challenges ADD COLUMN org_id TEXT;
UPDATE retailer_sessions
SET org_id = (SELECT r.org_id FROM resellers r WHERE lower(r.email)=retailer_sessions.retailer_email ORDER BY r.org_id LIMIT 1)
WHERE org_id IS NULL;
UPDATE retailer_otp_challenges
SET org_id = (SELECT r.org_id FROM resellers r WHERE lower(r.email)=retailer_otp_challenges.retailer_email ORDER BY r.org_id LIMIT 1)
WHERE org_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_retailer_sessions_org_email ON retailer_sessions(org_id, retailer_email, expires_at);
CREATE INDEX IF NOT EXISTS idx_retailer_otp_org_email ON retailer_otp_challenges(org_id, retailer_email, created_at);
