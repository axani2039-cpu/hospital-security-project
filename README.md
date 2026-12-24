# City Hospital Patient Appointment Portal — Security Assignment

See **DOCUMENTATION.md** for the full write-up (assets, attacks, mitigations, how to run sqlmap/Burp/ZAP).

## Quick start

```bash
# Vulnerable version — http://127.0.0.1:5000
cd vulnerable_app
pip install -r requirements.txt
python seed_db.py
python app.py

# Secured version — http://127.0.0.1:5001  (run in a second terminal)
cd secure_app
pip install -r requirements.txt
python seed_db.py
python app.py
```

Sample logins are printed by `seed_db.py` and also shown on each app's login page.

⚠️ Only attack `vulnerable_app` on your own machine / lab VM, per the assignment rules.
