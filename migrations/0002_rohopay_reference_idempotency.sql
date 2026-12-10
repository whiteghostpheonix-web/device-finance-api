-- Ensure one local ledger row per RohoPay payment attempt.
-- Apply only after reviewing the deployed D1 state and coordinating release.
CREATE UNIQUE INDEX IF NOT EXISTS idx_transactions_rohopay_reference_unique
ON transactions(reference)
WHERE provider = 'rohopay' AND reference IS NOT NULL;
