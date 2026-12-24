"""
VULNERABLE VERSION - Hospital Patient Appointment Portal
==========================================================
Built intentionally for a university security course assignment
(Option 2: "Secure Web Application"). This file contains DELIBERATE
vulnerabilities, each marked with a "VULNERABLE:" comment, so they can
be identified, exploited with sqlmap/Burp Suite/OWASP ZAP, and then
fixed in secure_app/app.py.

Run ONLY on your own machine / lab VM. Do not expose this to the internet.

Setup:
    pip install -r requirements.txt
    python seed_db.py
    python app.py
Then open http://127.0.0.1:5000
"""
from flask import Flask, render_template, request, redirect, url_for, session, g
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "supersecretkey123"  # VULNERABLE: hardcoded, weak, guessable secret key

DB_PATH = os.path.join(os.path.dirname(__file__), "hospital.db")


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]  # VULNERABLE: no password policy, stored in plaintext below
        name = request.form["name"]
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, password, "patient"),
            )
            db.commit()
            user_id = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
            db.execute("INSERT INTO patients (user_id, name) VALUES (?, ?)", (user_id, name))
            db.commit()
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            error = "Username already exists"
    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        # VULNERABLE: SQL built by string concatenation -> classic SQL Injection.
        # Try username:  admin' OR '1'='1
        query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
        cur = db.execute(query)
        user = cur.fetchone()
        # VULNERABLE: no limit on failed attempts -> brute force / credential stuffing possible
        if user:
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            session["username"] = user["username"]
            if user["role"] == "patient":
                return redirect(url_for("patient_dashboard"))
            else:
                return redirect(url_for("doctor_dashboard"))
        else:
            error = "Invalid username or password"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/patient/dashboard")
def patient_dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    db = get_db()
    patient = db.execute("SELECT * FROM patients WHERE user_id=?", (session["user_id"],)).fetchone()
    appointments = db.execute("SELECT * FROM appointments WHERE patient_id=?", (patient["id"],)).fetchall()
    doctors = db.execute("SELECT * FROM doctors").fetchall()
    return render_template("patient_dashboard.html", patient=patient, appointments=appointments, doctors=doctors)


@app.route("/search_doctors", methods=["GET", "POST"])
def search_doctors():
    results = []
    specialty = ""
    if request.method == "POST":
        specialty = request.form.get("specialty", "")
        db = get_db()
        like_pattern = f"%{specialty}%"
        results = db.execute(
            "SELECT * FROM doctors WHERE specialty LIKE ?",
            (like_pattern,),
        ).fetchall()
    return render_template("search_doctors.html", results=results, specialty=specialty)


@app.route("/book_appointment", methods=["POST"])
def book_appointment():
    if "user_id" not in session:
        return redirect(url_for("login"))
    db = get_db()
    patient = db.execute("SELECT * FROM patients WHERE user_id=?", (session["user_id"],)).fetchone()
    doctor_id = request.form["doctor_id"]
    date = request.form["date"]
    reason = request.form["reason"]
    db.execute(
        "INSERT INTO appointments (patient_id, doctor_id, date, reason, status) VALUES (?, ?, ?, ?, 'pending')",
        (patient["id"], doctor_id, date, reason),
    )
    db.commit()
    return redirect(url_for("patient_dashboard"))


@app.route("/appointment/<int:appointment_id>")
def appointment_detail(appointment_id):
    # VULNERABLE: Insecure Direct Object Reference (IDOR).
    # Any logged-in user (patient OR doctor) can view ANY appointment by guessing/incrementing the ID
    # in the URL -- there is no check that this appointment belongs to them.
    if "user_id" not in session:
        return redirect(url_for("login"))
    db = get_db()
    appt = db.execute(
        """SELECT appointments.*, patients.name as patient_name, doctors.name as doctor_name
           FROM appointments
           JOIN patients ON appointments.patient_id = patients.id
           JOIN doctors ON appointments.doctor_id = doctors.id
           WHERE appointments.id=?""",
        (appointment_id,),
    ).fetchone()
    return render_template("appointment_detail.html", appt=appt)


@app.route("/doctor/dashboard")
def doctor_dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    db = get_db()
    doctor = db.execute("SELECT * FROM doctors WHERE user_id=?", (session["user_id"],)).fetchone()
    appointments = db.execute(
        """SELECT appointments.*, patients.name as patient_name
           FROM appointments JOIN patients ON appointments.patient_id = patients.id
           WHERE doctor_id=?""",
        (doctor["id"],),
    ).fetchall()
    return render_template("doctor_dashboard.html", doctor=doctor, appointments=appointments)


@app.route("/doctor/update_status/<int:appointment_id>", methods=["POST"])
def update_status(appointment_id):
    # VULNERABLE: no check that the logged-in doctor actually owns this appointment (role is
    # checked loosely client-side only, not re-verified against the specific resource server-side).
    if "user_id" not in session:
        return redirect(url_for("login"))
    new_status = request.form["status"]
    db = get_db()
    db.execute("UPDATE appointments SET status=? WHERE id=?", (new_status, appointment_id))
    db.commit()
    return redirect(url_for("doctor_dashboard"))


if __name__ == "__main__":
    # VULNERABLE: debug=True exposes the interactive Werkzeug debugger (remote code execution risk)
    # and host="0.0.0.0" with no TLS means credentials travel in plaintext over HTTP.
   app.run(host="127.0.0.1", port=5000, debug=True)
