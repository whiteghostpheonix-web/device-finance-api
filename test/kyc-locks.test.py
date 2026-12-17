import sqlite3
import unittest
from pathlib import Path


class KycLockTriggerTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE devices (
          imei TEXT PRIMARY KEY, org_id TEXT, enrollment_status TEXT,
          customer_name TEXT, customer_phone TEXT, nin TEXT,
          guarantor1_name TEXT, guarantor1_phone TEXT, guarantor1_nin TEXT,
          guarantor2_name TEXT, guarantor2_phone TEXT, guarantor2_nin TEXT
        );
        CREATE TABLE customers (
          id INTEGER PRIMARY KEY, imei TEXT, org_id TEXT, full_name TEXT, phone TEXT,
          nin TEXT, dob TEXT, address TEXT, photo_url TEXT, photo_with_reseller_url TEXT,
          device_photo_url TEXT, id_front_url TEXT, id_back_url TEXT, occupation TEXT,
          monthly_income REAL, kyc_status TEXT, nin_verified INTEGER
        );
        CREATE TABLE guarantors (
          id INTEGER PRIMARY KEY, customer_imei TEXT, org_id TEXT, slot INTEGER,
          full_name TEXT, phone TEXT, nin TEXT, relationship TEXT, address TEXT,
          occupation TEXT, photo_url TEXT, id_front_url TEXT
        );
        CREATE TABLE resellers (
          email TEXT, org_id TEXT, name TEXT, phone TEXT, region TEXT, address TEXT,
          nin TEXT, id_front_url TEXT, id_back_url TEXT, occupation TEXT,
          photo_url TEXT, nin_verified INTEGER
        );
        """)
        migration = Path(__file__).resolve().parents[1] / "migrations" / "0011_kyc_lock_triggers.sql"
        self.db.executescript(migration.read_text(encoding="utf-8"))
        self.db.execute(
            "INSERT INTO devices(imei,org_id,enrollment_status,customer_name) VALUES(?,?,?,?)",
            ("356789012345678", "org-a", "enrolled", "Original Customer"),
        )
        self.db.execute(
            "INSERT INTO customers(imei,org_id,full_name,phone,nin) VALUES(?,?,?,?,?)",
            ("356789012345678", "org-a", "Original Customer", "+256700000001", "CM123456789012"),
        )
        self.db.execute(
            "INSERT INTO guarantors(customer_imei,org_id,slot,full_name,phone,relationship) VALUES(?,?,?,?,?,?)",
            ("356789012345678", "org-a", 1, "Original Guarantor", "+256700000002", "friend"),
        )
        self.db.execute(
            "INSERT INTO resellers(email,org_id,name,phone,nin_verified,photo_url) VALUES(?,?,?,?,?,?)",
            ("retailer@example.com", "org-a", "Original Retailer", "+256700000003", 1, "old.jpg"),
        )

    def authorize(self, table, entity_id, auth_id):
        self.db.execute(
            "INSERT INTO kyc_amendment_authorizations(id,table_name,entity_id,org_id,expires_at) "
            "VALUES(?,?,?,?,datetime('now','+5 minutes'))",
            (auth_id, table, str(entity_id), "org-a"),
        )

    def test_customer_device_guarantor_and_retailer_locks(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE customers SET full_name='Blocked' WHERE imei='356789012345678'")
        self.authorize("customers", "356789012345678", "customer-auth")
        self.db.execute("UPDATE customers SET full_name='Corrected Customer' WHERE imei='356789012345678'")
        self.assertIsNotNone(self.db.execute(
            "SELECT used_at FROM kyc_amendment_authorizations WHERE id='customer-auth'"
        ).fetchone()["used_at"])

        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE devices SET customer_name='Blocked' WHERE imei='356789012345678'")
        self.authorize("devices", "356789012345678", "device-auth")
        self.db.execute("UPDATE devices SET customer_name='Corrected Customer' WHERE imei='356789012345678'")

        guarantor_id = self.db.execute("SELECT id FROM guarantors").fetchone()["id"]
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE guarantors SET full_name='Blocked' WHERE id=?", (guarantor_id,))
        self.authorize("guarantors", guarantor_id, "guarantor-auth")
        self.db.execute("UPDATE guarantors SET full_name='Corrected Guarantor' WHERE id=?", (guarantor_id,))

        # Retailer profile photos remain editable, but verified identity fields do not.
        self.db.execute("UPDATE resellers SET photo_url='new.jpg' WHERE email='retailer@example.com'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE resellers SET name='Blocked' WHERE email='retailer@example.com'")
        self.authorize("resellers", "retailer@example.com", "retailer-auth")
        self.db.execute("UPDATE resellers SET name='Corrected Retailer',nin_verified=0 WHERE email='retailer@example.com'")

    def test_locked_kyc_cannot_be_deleted(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM customers WHERE imei='356789012345678'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM guarantors WHERE customer_imei='356789012345678'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM resellers WHERE email='retailer@example.com'")

    def test_expired_authorization_does_not_unlock_customer_kyc(self):
        self.db.execute(
            "INSERT INTO kyc_amendment_authorizations(id,table_name,entity_id,org_id,expires_at) "
            "VALUES('expired-auth','customers','356789012345678','org-a',datetime('now','-1 minute'))"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE customers SET full_name='Blocked' WHERE imei='356789012345678'")


if __name__ == "__main__":
    unittest.main()
