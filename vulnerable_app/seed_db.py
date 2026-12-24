"""
Seed script for the VULNERABLE version of the Hospital Patient Appointment Portal.
Run this once to create hospital.db with sample data.

NOTE (intentional for the assignment): passwords are stored in PLAINTEXT here.
This is one of the vulnerabilities you are meant to identify and later fix
in secure_app/.
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "hospital.db")

SCHEMA = """
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS patients;
DROP TABLE IF EXISTS doctors;
DROP TABLE IF EXISTS appointments;

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,      -- VULNERABLE: plaintext password storage
    role TEXT NOT NULL           -- 'patient' or 'doctor'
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

    # Sample users -- plaintext passwords on purpose (vulnerable version)
    users = [
        ("alice", "alice123", "patient"),
        ("bob", "bobpass", "patient"),
        ("dr_sara", "doctorpass", "doctor"),
        ("dr_omar", "qwerty", "doctor"),
    ]
    conn.executemany("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", users)
    conn.commit()

    user_ids = {row[0]: conn.execute("SELECT id FROM users WHERE username=?", (row[0],)).fetchone()[0] for row in users}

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
        (patient1, doctor1, "2026-12-20", "Chest pain follow-up", "pending")
    )
    # A second, unrelated patient's appointment with a private reason -- used to
    # demonstrate the IDOR vulnerability (alice should NOT be able to see this).
    conn.execute(
        "INSERT INTO appointments (patient_id, doctor_id, date, reason, status) VALUES (?, ?, ?, ?, ?)",
        (patient2, doctor2, "2026-12-21", "CONFIDENTIAL: suspected skin condition, bob's private note", "pending")
    )
    conn.commit()
    conn.close()
    print(f"Seeded database at {DB_PATH}")
    print("Sample logins:")
    for u in users:
        print(f"  username={u[0]:10s} password={u[1]:12s} role={u[2]}")

if __name__ == "__main__":
    seed()
