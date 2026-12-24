# City Hospital Patient Appointment Portal — Security Assignment

A side-by-side Flask project (`vulnerable_app/` vs. `secure_app/`) built with SQLite (`hospital.db`) and Jinja2 templates for practical web security testing and mitigation. For the full technical write-up, asset mapping, exploitation steps, and mitigations, see [DOCUMENTATION.md](DOCUMENTATION.md).

## Links

- **GitHub Repository:** https://github.com/axani2039-cpu/hospital-security-project.git
- **Before & After Report & Videos (Google Drive):** https://drive.google.com/drive/folders/1gx1R7gQfzAPGcB4x33tD3fpORKwYNEfl?usp=drive_link

## Project Structure

- `vulnerable_app/` — Intentionally vulnerable Flask app for local testing
- `secure_app/` — Hardened Flask app with mitigations and `sqlmap` output logs
- `DOCUMENTATION.md` — Full security report and technical documentation
- `before and after report.txt` — Summary notes for before/after test artifacts

## Quick Start

```bash
# Vulnerable version — [http://127.0.0.1:5000](http://127.0.0.1:5000)
cd vulnerable_app
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python seed_db.py
python app.py
