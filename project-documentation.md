# Hospital Patient Appointments Portal — Security Documentation

* **Course:** Cybersecurity Basics
* **Project Option:** Option 2 — Secure Web Application
* **Application Name:** Hospital Patient Appointments Portal (`hospital-security-project`)
* **Tech Stack:** Python (`Flask==3.0.3`), SQLite (`hospital.db`), HTML/Jinja2 Templates, `Flask-WTF==1.2.1`, `Werkzeug==3.0.3`
* **GitHub Repository:** https://github.com/axani2039-cpu/hospital-security-project.git
* **Evidence Archive (Google Drive):** https://drive.google.com/drive/folders/1gx1R7gQfzAPGcB4x33tD3fpORKwYNEfl?usp=drive_link

## Team Members

1. أندرو سمير حنس
2. بيشوي اميل فايق
3. جورج إبراهيم جاد إبراهيم
4. سمعان ماجد ميخائيل عزمي
5. أكسانى ايمن نبيل زكى
6. أنوار مبروك عطيو مسعود
7. نور محمد فوزي حرحش

---

## 1. Organization & Web Application Overview

The selected organization category is **Healthcare (Hospital)**, and the developed web application is a **Patient Appointments Portal**. The repository provides two side-by-side Flask applications for comparison and practical security testing:

* **`vulnerable_app/`:** The intentionally vulnerable version used to demonstrate and execute attacks locally (`http://127.0.0.1:5000`).
* **`secure_app/`:** The hardened version with security mitigations applied (`http://127.0.0.1:5001`), plus `sqlmap` verification output logs.

### Core Features & Architecture

* **Authentication Pages:** Account registration and login (`register.html`, `login.html`).
* **Role-Based Dashboards:**
  * **Patient (`patient_dashboard.html`):** View personal appointments, search doctors (`search_doctors.html`), and book appointments.
  * **Doctor (`doctor_dashboard.html`):** View assigned appointments and inspect appointment details (`appointment_detail.html`).
* **Database:** SQLite database (`hospital.db`) populated with dummy test data via `seed_db.py`.

---

## 2. Application Assets & Access Mapping

| \# | Asset | Related Feature / File | Authorized Role(s) | Criticality |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **User Accounts & Credentials (Passwords)** | `register.html`, `login.html`, `hospital.db` | Patient, Doctor | Critical |
| 2 | **Session Tokens / Cookies** | All authenticated routes (`app.py`) | Patient, Doctor | Critical |
| 3 | **Database (`hospital.db`)** | `seed_db.py`, `app.py` | Server-side only | Critical |
| 4 | **Appointment Records** | `appointment_detail.html`, dashboards | Owner Patient & Assigned Doctor | High |
| 5 | **Doctor Directory & Search Endpoint** | `search_doctors.html` | Patient / Public | Medium |
| 6 | **Source Code & Secret Keys** | `app.py`, `templates/`, `requirements.txt` | Dev / Server Admin | Critical |
| 7 | **Flask Debug Console / Server Config** | `app.py` (Werkzeug debugger) | Admin Only (Disabled in production) | High |

---

## 3. Vulnerabilities vs. Attacks (Clearly Separated)

> **⚠️ Ethics & Scope Note:** All tests and attacks were conducted exclusively against local lab instances (`127.0.0.1` / `localhost`). All data in `hospital.db` is dummy data.

### 3.1 Security Vulnerabilities (Code & Design Flaws)

| \# | Vulnerability | Target Asset / File | Before (Vulnerable State) | After (Mitigated State) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Plaintext Password Storage** | User credentials in `hospital.db` | Passwords stored in plaintext inside the users table. | Salted password hashing applied using `Werkzeug==3.0.3` before database storage. |
| 2 | **Flask Debug Mode Enabled** | Flask Server (`app.py`) | Running with `debug=True` exposed stack traces and internal server details. | Disabled debug mode (`debug=False`) and hid detailed error outputs from end users. |
| 3 | **Missing Account Lockout** | `login.html` / Auth route | Unlimited consecutive failed login attempts allowed. | Account lockout policy temporarily locks accounts after a threshold of failed attempts. |
| 4 | **Broken Access Control / IDOR** | `appointment_detail.html` | Missing server-side ownership verification allowed viewing other patients' records via URL ID manipulation. | Strict server-side role & ownership checks enforced before rendering appointment details. |

### 3.2 Attacks & Practical Exploitation

| \# | Attack | Target Asset / Endpoint | Before (Exploitation Result) | After (Mitigation Verification) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **SQL Injection (SQLi)** | Login Form & Doctor Search (`hospital.db`) | Direct string concatenation enabled `sqlmap` to enumerate databases and dump table contents. | All SQL queries refactored to **Parameterized Queries (Prepared Statements)**. |
| 2 | **Cross-Site Request Forgery (CSRF)** | State-changing POST forms (`login.html`, `register.html`, booking) | External test page (`127.0.0.1_8000_csrf_test.html`) triggered unauthorized requests due to missing tokens. | CSRF token validation enforced via `Flask-WTF==1.2.1` on state-changing POST requests. |
| 3 | **IDOR Exploitation** | `appointment_detail.html` | Modifying the appointment `id` in the URL or intercepting requests exposed unauthorized patient data. | Server rejects unauthorized requests with access checks. |

---

## 4. How to Run Locally

### Prerequisites

* Python 3.10+

### Running the Vulnerable App (`http://127.0.0.1:5000`)

```bash
cd vulnerable_app
python -m venv venv
.\venv\Scripts\Activate.ps1   # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python seed_db.py
python app.py
```

### Running the Secured App (`http://127.0.0.1:5001`)

Open a second terminal and run:

```bash
cd secure_app
python -m venv venv
.\venv\Scripts\Activate.ps1   # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python seed_db.py
python app.py
```

> Sample login credentials are printed by `seed_db.py` and displayed on each app's login page.

---

## 5. Automated Vulnerability Scan Reports (Before & After)

* **Vulnerability Scanner Used:** OWASP ZAP (Zed Attack Proxy)
* **Scan Target:** Local Flask instances (`http://127.0.0.1:5000` for `vulnerable_app/` and `http://127.0.0.1:5001` for `secure_app/`)
* **Scan Report — Before Securing (`vulnerable_app/`):**
  * \[Insert OWASP ZAP report summary / alert counts (High, Medium, Low, Informational) or Google Drive link here\]
* **Scan Report — After Securing (`secure_app/`):**
  * \[Insert OWASP ZAP report summary / alert counts after applying mitigations or Google Drive link here\]

---

## 6. Additional Production Hardening Checklist

* **HTTPS / TLS:** Encrypt all client-server traffic.
* **Secure Session Cookies:** Enforce `HttpOnly`, `Secure`, and `SameSite` flags.
* **Strong Password Policy:** Require length and complexity rules during registration.
* **Firewall Rules:** Restrict inbound traffic to required ports only.