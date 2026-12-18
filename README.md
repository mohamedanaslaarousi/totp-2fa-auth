# TOTP 2FA Login

A small Flask app that adds two-factor authentication to a login system. After entering a password, the user has to enter a 6-digit code from an authenticator app (Google Authenticator, Authy, etc.) or one of their backup codes.

## What it does

- Register and log in with a username and password (passwords are hashed with Werkzeug's scrypt)
- Turn on 2FA by scanning a QR code with an authenticator app
- 8 one-time backup codes, saved as hashes and shown only once
- Account lock for 5 minutes after 5 wrong attempts
- Tests with pytest

## Run it

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export SECRET_KEY="pick-a-long-random-string"
python app.py
```

Then open http://127.0.0.1:5000.

## Tests

```bash
pytest -q
```

## Files

- `app.py` - the whole app (routes, database, 2FA logic)
- `templates/` - HTML pages
- `tests/test_auth.py` - tests
- `EXPLAINED.md` - step-by-step explanation of how it works

## Not done yet

- CSRF protection on forms
- Stopping a code from being reused inside its 30-second window
- Encrypting the 2FA secrets in the database
- Rate limiting by IP address
- Option to turn 2FA off or make new backup codes
- HTTPS and secure cookies for real deployment
