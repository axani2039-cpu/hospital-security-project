"""
SECURED VERSION - Hospital Patient Appointment Portal
=======================================================
This is the patched version of vulnerable_app/app.py. Every fix below is
labelled "FIX:" and references the vulnerability it closes, so you can map
it 1:1 back to the assignment's "Mitigation strategies" section.

Setup:
    pip install -r requirements.txt
    python seed_db.py
    python app.py
Then open http://127.0.0.1:5001   (different port so you can run both apps side by side)

For a local HTTPS demo (mitigation: "HTTPS with a TLS certificate"), run instead:
    flask --app app run --port 5001 --cert=adhoc
(accept the browser's self-signed-certificate warning; this is only for local testing)
"""
from flask import Flask, render_template, request, redirect, url_for, session, g, abort
from flask_wtf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
import re
import time
from functools import wraps

app = Flask(__name__)

# FIX (hardcoded weak secret key): load from an environment variable instead;
# falls back to a random key per run ONLY for local dev convenience.
app.secret_key = os.environ.get("APP_SECRET_KEY") or os.urandom(32)

# FIX (session cookie hardening): cookies are HttpOnly (JS can't read them),
# SameSite=Lax (reduces CSRF exposure), and marked Secure when served over HTTPS.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FORCE_HTTPS", "0") == "1",  # set env FORCE_HTTPS=1 when behind TLS
    PERMANENT_SESSION_LIFETIME=1800,  # 30 min idle timeout
)

# FIX (no CSRF protection): every state-changing POST now requires a valid CSRF token.
csrf = CSRFProtect(app)

DB_PATH = os.path.join(os.path.dirname(__file__), "hospital.db")

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5 minutes

PASSWORD_POLICY = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}$")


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


# ---------------------------------------------------------------------------
# FIX (no server-side role / auth checks): reusable decorators enforce auth
# and role on every protected route, not just by hiding links in the UI.
# ---------------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def role_required(role):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if session.get("role") != role:
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator


@app.after_request
def set_security_headers(resp):
    # FIX (missing security headers): basic hardening headers.
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        name = request.form.get("name", "").strip()

        # FIX (no password policy -> weak passwords enable brute force):
        # enforce length + complexity server-side (the HTML `minlength` + pattern
        # hints on the form are only a UX convenience, never trust client-side checks alone).
        if not username or not name:
            error = "Name and username are required."
        elif not PASSWORD_POLICY.match(password):
            error = "Password must be 10+ characters with upper, lower, digit, and symbol."
        else:
            db = get_db()
            try:
                # FIX (SQL injection): parameterized query, never string concatenation.
                db.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), "patient"),
                )
                db.commit()
                user_id = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
                db.execute("INSERT INTO patients (user_id, name) VALUES (?, ?)", (user_id, name))
                db.commit()
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "Username already exists."
    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()

        # FIX (SQL injection in login query): parameterized query.
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

        # FIX (no brute-force protection): account lockout after repeated failures.
        now = time.time()
        if user and user["locked_until"] and float(user["locked_until"]) > now:
            wait = int(float(user["locked_until"]) - now)
            error = f"Account temporarily locked. Try again in {wait}s."
        elif user and check_password_hash(user["password_hash"], password):
            db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (user["id"],))
            db.commit()
            session.clear()
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            session["username"] = user["username"]
            if user["role"] == "patient":
                return redirect(url_for("patient_dashboard"))
            else:
                return redirect(url_for("doctor_dashboard"))
        else:
            if user:
                attempts = (user["failed_attempts"] or 0) + 1
                locked_until = None
                if attempts >= MAX_FAILED_ATTEMPTS:
                    locked_until = now + LOCKOUT_SECONDS
                    attempts = 0
                db.execute(
                    "UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                    (attempts, locked_until, user["id"]),
                )
                db.commit()
            # FIX (username enumeration): identical generic error whether the
            # username exists or not.
            error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/patient/dashboard")
@role_required("patient")
def patient_dashboard():
    db = get_db()
    patient = db.execute("SELECT * FROM patients WHERE user_id=?", (session["user_id"],)).fetchone()
    appointments = db.execute("SELECT * FROM appointments WHERE patient_id=?", (patient["id"],)).fetchall()
    doctors = db.execute("SELECT * FROM doctors").fetchall()
    return render_template("patient_dashboard.html", patient=patient, appointments=appointments, doctors=doctors)


@app.route("/search_doctors", methods=["GET", "POST"])
@login_required
def search_doctors():
    results = []
    specialty = ""
    if request.method == "POST":
        specialty = request.form.get("specialty", "")
        db = get_db()
        # FIX (SQL injection via search form): parameterized LIKE query. The
        # wildcard characters are added in Python, never concatenated into the
        # SQL string itself.
        like_pattern = f"%{specialty}%"
        results = db.execute("SELECT * FROM doctors WHERE specialty LIKE ?", (like_pattern,)).fetchall()
    return render_template("search_doctors.html", results=results, specialty=specialty)


@app.route("/book_appointment", methods=["POST"])
@role_required("patient")
def book_appointment():
    db = get_db()
    patient = db.execute("SELECT * FROM patients WHERE user_id=?", (session["user_id"],)).fetchone()
    doctor_id = request.form.get("doctor_id", "")
    date = request.form.get("date", "")
    reason = request.form.get("reason", "")

    # FIX (no input validation): confirm the doctor actually exists before inserting.
    doctor = db.execute("SELECT id FROM doctors WHERE id=?", (doctor_id,)).fetchone()
    if not doctor or not date:
        abort(400)

    db.execute(
        "INSERT INTO appointments (patient_id, doctor_id, date, reason, status) VALUES (?, ?, ?, ?, 'pending')",
        (patient["id"], doctor_id, date, reason),
    )
    db.commit()
    return redirect(url_for("patient_dashboard"))


@app.route("/appointment/<int:appointment_id>")
@login_required
def appointment_detail(appointment_id):
    db = get_db()
    appt = db.execute(
        """SELECT appointments.*, patients.user_id as patient_user_id, doctors.user_id as doctor_user_id,
                  patients.name as patient_name, doctors.name as doctor_name
           FROM appointments
           JOIN patients ON appointments.patient_id = patients.id
           JOIN doctors ON appointments.doctor_id = doctors.id
           WHERE appointments.id=?""",
        (appointment_id,),
    ).fetchone()

    if not appt:
        abort(404)

    # FIX (IDOR): verify the logged-in user actually owns this record --
    # either the patient it belongs to, or the doctor assigned to it.
    is_owner_patient = session.get("role") == "patient" and appt["patient_user_id"] == session["user_id"]
    is_owner_doctor = session.get("role") == "doctor" and appt["doctor_user_id"] == session["user_id"]
    if not (is_owner_patient or is_owner_doctor):
        abort(403)

    return render_template("appointment_detail.html", appt=appt)


@app.route("/doctor/dashboard")
@role_required("doctor")
def doctor_dashboard():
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
@role_required("doctor")
def update_status(appointment_id):
    db = get_db()
    doctor = db.execute("SELECT id FROM doctors WHERE user_id=?", (session["user_id"],)).fetchone()

    # FIX (IDOR / broken access control on a write): only the doctor actually
    # assigned to this appointment may change its status.
    appt = db.execute("SELECT * FROM appointments WHERE id=? AND doctor_id=?", (appointment_id, doctor["id"])).fetchone()
    if not appt:
        abort(403)

    new_status = request.form.get("status", "")
    if new_status not in ("pending", "confirmed", "completed", "cancelled"):
        abort(400)

    db.execute("UPDATE appointments SET status=? WHERE id=?", (new_status, appointment_id))
    db.commit()
    return redirect(url_for("doctor_dashboard"))


if __name__ == "__main__":
    # FIX (debug mode + unrestricted bind): debug off; bind to localhost only
    # for this local assignment demo (use a real WSGI server + reverse proxy + TLS in production).
    app.run(debug=False, host="127.0.0.1", port=5001)
