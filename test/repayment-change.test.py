import sqlite3
import unittest


class RepaymentChangeTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE schedules(
          id INTEGER PRIMARY KEY AUTOINCREMENT, device_imei TEXT, plan_id INTEGER,
          installment_number INTEGER, due_date TEXT, amount_due_ugx REAL,
          amount_paid_ugx REAL DEFAULT 0, status TEXT DEFAULT 'pending', org_id TEXT,
          UNIQUE(device_imei,installment_number)
        );
        CREATE TABLE transactions(id INTEGER PRIMARY KEY,device_imei TEXT,org_id TEXT,status TEXT);
        CREATE TABLE repayment_change_requests(
          id TEXT PRIMARY KEY,device_imei TEXT,org_id TEXT,status TEXT DEFAULT 'pending',
          outstanding_balance_ugx INTEGER,approved_schedule_json TEXT
        );
        INSERT INTO schedules(device_imei,plan_id,installment_number,due_date,amount_due_ugx,amount_paid_ugx,status,org_id)
        VALUES
          ('356789012345678',7,1,'2026-12-01',10000,3000,'overdue','org-a'),
          ('356789012345678',7,2,'2027-01-01',10000,0,'pending','org-a'),
          ('356789012345678',7,3,'2027-02-01',10000,0,'pending','org-a');
        INSERT INTO repayment_change_requests(id,device_imei,org_id,status,outstanding_balance_ugx)
        VALUES('req-1','356789012345678','org-a','pending',27000);
        """)
        migration = __import__("pathlib").Path(__file__).resolve().parents[1] / "migrations" / "0012_immutable_repayment_terms.sql"
        self.db.executescript(migration.read_text(encoding="utf-8"))
        self.imei, self.org, self.request_id = "356789012345678", "org-a", "req-1"
        self.db.commit()

    def current_schedules(self):
        return self.db.execute(
            "SELECT * FROM schedules WHERE device_imei=? AND org_id=? "
            "AND status IN ('pending','overdue') AND amount_due_ugx>amount_paid_ugx ORDER BY installment_number",
            (self.imei, self.org),
        ).fetchall()

    def apply_change(self, count):
        current = self.current_schedules()
        outstanding = sum(max(0, round(r["amount_due_ugx"] - r["amount_paid_ugx"])) for r in current)
        max_no = self.db.execute(
            "SELECT COALESCE(MAX(installment_number),0) n FROM schedules WHERE device_imei=? AND org_id=?",
            (self.imei, self.org),
        ).fetchone()["n"]
        base, remainder = divmod(outstanding, count)
        new_rows = [
            (max_no + i + 1, f"2027-03-{i+1:02d}", base + (1 if i < remainder else 0))
            for i in range(count)
        ]
        self.db.commit()
        self.db.execute("BEGIN")
        first = self.db.execute(
            "UPDATE repayment_change_requests SET status='applying' WHERE id=? AND status='pending' "
            "AND ROUND(COALESCE((SELECT SUM(CASE WHEN amount_due_ugx>amount_paid_ugx "
            "THEN amount_due_ugx-amount_paid_ugx ELSE 0 END) FROM schedules "
            "WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue')),0))=? "
            "AND (SELECT COUNT(*) FROM schedules WHERE device_imei=? AND org_id=? "
            "AND status IN ('pending','overdue') AND amount_due_ugx>amount_paid_ugx)=? "
            "AND (SELECT COUNT(*) FROM transactions WHERE device_imei=? AND org_id=? "
            "AND status IN ('pending','processing'))=0",
            (self.request_id,self.imei,self.org,outstanding,self.imei,self.org,len(current),self.imei,self.org),
        ).rowcount
        self.db.execute(
            "UPDATE schedules SET status='superseded' WHERE device_imei=? AND org_id=? "
            "AND status IN ('pending','overdue') "
            "AND EXISTS(SELECT 1 FROM repayment_change_requests WHERE id=? AND status='applying')",
            (self.imei,self.org,self.request_id),
        )
        for number, due_date, amount in new_rows:
            self.db.execute(
                "INSERT INTO schedules(device_imei,plan_id,installment_number,due_date,amount_due_ugx,amount_paid_ugx,status,org_id) "
                "SELECT ?,7,?,?,?,0,'pending',? WHERE EXISTS("
                "SELECT 1 FROM repayment_change_requests WHERE id=? AND status='applying')",
                (self.imei,number,due_date,amount,self.org,self.request_id),
            )
        self.db.execute(
            "UPDATE repayment_change_requests SET status='approved',outstanding_balance_ugx=?,approved_schedule_json=? "
            "WHERE id=? AND status='applying'",
            (outstanding,str(new_rows),self.request_id),
        )
        self.db.commit()
        return first, outstanding, new_rows

    def test_revised_schedule_contains_only_outstanding_balance(self):
        first, outstanding, new_rows = self.apply_change(4)
        self.assertEqual(first, 1)
        self.assertEqual(outstanding, 27000)
        self.assertEqual(sum(row[2] for row in new_rows), 27000)
        active = self.db.execute(
            "SELECT * FROM schedules WHERE device_imei=? AND org_id=? AND status IN ('pending','overdue')",
            (self.imei,self.org),
        ).fetchall()
        self.assertEqual(len(active), 4)
        self.assertEqual(sum(r["amount_due_ugx"] - r["amount_paid_ugx"] for r in active), 27000)
        old_partial = self.db.execute(
            "SELECT amount_paid_ugx,status FROM schedules WHERE installment_number=1 AND device_imei=?",
            (self.imei,),
        ).fetchone()
        self.assertEqual(old_partial["amount_paid_ugx"], 3000)
        self.assertEqual(old_partial["status"], "superseded")
        self.assertEqual(self.db.execute(
            "SELECT status FROM repayment_change_requests WHERE id='req-1'"
        ).fetchone()["status"], "approved")

    def test_assigned_plan_terms_and_original_schedule_rows_are_immutable(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE schedules SET plan_id=8 WHERE installment_number=1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE schedules SET due_date='2027-05-01' WHERE installment_number=2")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE schedules SET amount_due_ugx=999 WHERE installment_number=3")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM schedules WHERE installment_number=1")

    def test_pending_provider_payment_prevents_schedule_replacement(self):
        self.db.execute(
            "INSERT INTO transactions(id,device_imei,org_id,status) VALUES(1,?,?, 'pending')",
            (self.imei,self.org),
        )
        first, _, _ = self.apply_change(4)
        self.assertEqual(first, 0)
        self.assertEqual(len(self.current_schedules()), 3)
        self.assertEqual(self.db.execute(
            "SELECT status FROM repayment_change_requests WHERE id='req-1'"
        ).fetchone()["status"], "pending")


if __name__ == "__main__":
    unittest.main()
