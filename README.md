# SecureFilePortal

A Flask-based Secure File Upload, Malware Scanning, Quarantine Management, and Security Reporting Portal with Google OpenID Connect (OIDC) authentication.

## Key Features
- **Google OIDC Authentication**: Passwordless public sign-in and automatic user registration using verified Google accounts (`Authlib`).
- **Safe Account Linking**: Protects existing accounts from automatic takeover by requiring password verification before linking a Google identity.
- **File Upload & Malware Analysis**: Extension validation, SHA-256 hashing, heuristic threat scoring, MITRE ATT&CK mapping, and VirusTotal cloud lookups.
- **Quarantine Isolation**: Suspicious files are automatically isolated outside public static directories and served strictly as sandboxed attachments.
- **PDF Security Reports & Audit Logs**: Downloadable ReportLab PDF analysis summaries and per-user activity tracking.
- **Role-Based Access Control (RBAC)**: Admin dashboard for managing users, roles, and uploaded/quarantined files.
- **Production Security Hardening**: CSRF protection, rate limiting (`Flask-Limiter`), secure `HttpOnly`/`SameSite` session cookies, reverse-proxy HTTPS (`ProxyFix`), and security response headers.

## Local Setup (Python 3.12)
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# Fill in SECRET_KEY, JWT_SECRET_KEY, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, VT_API_KEY
python app.py
```

## Running Tests
```bash
python -m pytest -v tests/
```

## Production Run
```bash
gunicorn --config gunicorn.conf.py app:app
```
