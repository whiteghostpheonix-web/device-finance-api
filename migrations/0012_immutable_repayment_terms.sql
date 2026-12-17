-- Preserve the exact terms originally assigned to every device instalment.
-- Approved rescheduling supersedes old unpaid rows and appends new rows; it never edits or deletes the original schedule.
CREATE TRIGGER IF NOT EXISTS trg_schedule_terms_immutable
BEFORE UPDATE OF plan_id, due_date, amount_due_ugx ON schedules
WHEN NEW.plan_id IS NOT OLD.plan_id
  OR NEW.due_date IS NOT OLD.due_date
  OR NEW.amount_due_ugx IS NOT OLD.amount_due_ugx
BEGIN
  SELECT RAISE(ABORT, 'Assigned repayment terms are immutable; submit a customer repayment-change request for admin review');
END;

CREATE TRIGGER IF NOT EXISTS trg_schedule_history_no_delete
BEFORE DELETE ON schedules
BEGIN
  SELECT RAISE(ABORT, 'Repayment schedule history cannot be deleted');
END;
