"""
Seed script for the SECURED version of the Hospital Patient Appointment Portal.
Passwords are hashed with Werkzeug's PBKDF2-based generate_password_hash
(fix for the plaintext-password vulnerability in vulnerable_app/).
"""
import sqlite3
import os
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), "hospital.db")

SCHEMA = """
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS patients;
DROP TABLE IF EXISTS doctors;
DROP TABLE IF EXISTS appointments;

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,          -- FIX: salted hash instead of plaintext
    role TEXT NOT NULL,
    failed_attempts INTEGER DEFAULT 0,    -- FIX: supports account lockout
    locked_until TEXT
);

CREATE TABLE patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE doctors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    specialty TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE appointments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL,
    doctor_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    reason TEXT,
    status TEXT DEFAULT 'pending',
    FOREIGN KEY(patient_id) REFERENCES patients(id),
    FOREIGN KEY(doctor_id) REFERENCES doctors(id)
);
"""

def seed():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)

    users = [
        ("alice", "Alice#Str0ngPass!", "patient"),
        ("bob", "Bob#Str0ngPass!", "patient"),
        ("dr_sara", "DrSara#Str0ngPass!", "doctor"),
        ("dr_omar", "DrOmar#Str0ngPass!", "doctor"),
    ]
    for username, plain_password, role in users:
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(plain_password), role),
        )
    conn.commit()

    user_ids = {u[0]: conn.execute("SELECT id FROM users WHERE username=?", (u[0],)).fetchone()[0] for u in users}

    conn.execute("INSERT INTO patients (user_id, name) VALUES (?, ?)", (user_ids["alice"], "Alice Mostafa"))
    conn.execute("INSERT INTO patients (user_id, name) VALUES (?, ?)", (user_ids["bob"], "Bob Hany"))
    conn.execute("INSERT INTO doctors (user_id, name, specialty) VALUES (?, ?, ?)", (user_ids["dr_sara"], "Dr. Sara Adel", "Cardiology"))
    conn.execute("INSERT INTO doctors (user_id, name, specialty) VALUES (?, ?, ?)", (user_ids["dr_omar"], "Dr. Omar Khaled", "Dermatology"))
    conn.commit()

    patient1 = conn.execute("SELECT id FROM patients WHERE user_id=?", (user_ids["alice"],)).fetchone()[0]
    patient2 = conn.execute("SELECT id FROM patients WHERE user_id=?", (user_ids["bob"],)).fetchone()[0]
    doctor1 = conn.execute("SELECT id FROM doctors WHERE user_id=?", (user_ids["dr_sara"],)).fetchone()[0]
    doctor2 = conn.execute("SELECT id FROM doctors WHERE user_id=?", (user_ids["dr_omar"],)).fetchone()[0]
    conn.execute(
        "INSERT INTO appointments (patient_id, doctor_id, date, reason, status) VALUES (?, ?, ?, ?, ?)",
        (patient1, doctor1, "2026-12-20", "Chest pain follow-up", "pending"),
    )
    conn.execute(
        "INSERT INTO appointments (patient_id, doctor_id, date, reason, status) VALUES (?, ?, ?, ?, ?)",
        (patient2, doctor2, "2026-12-21", "CONFIDENTIAL: suspected skin condition, bob's private note", "pending"),
    )
    conn.commit()
    conn.close()
    print(f"Seeded SECURED database at {DB_PATH}")
    print("Sample logins (passwords are now hashed in storage, shown here only for your testing):")
    for u in users:
        print(f"  username={u[0]:10s} password={u[1]:20s} role={u[2]}")

if __name__ == "__main__":
    seed()
