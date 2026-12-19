# SafeSpend – Expense Tracker (secure Flask app)

A small Flask app where each user records and manages their own expenses.
Invented data only. Run on localhost only.

Built with Python, Flask, Jinja, SQLite and pytest.

## Setup
1. python3 -m venv venv
2. source venv/bin/activate
3. pip install -r requirements.txt
4. Copy .env.example to .env and fill in two values:
   - SECRET_KEY: any long random string
   - FIELD_KEY: run
     python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
5. python3 app.py (the database is created automatically)
6. Open http://localhost:5000

## Run the tests
The .env file from step 4 must exist first.

python3 -m pytest test_app.py -v

The tests use a temporary database, so they do not touch your data.

## Test accounts
The database starts empty, so register these two accounts at /register first:

- Username: demo_user   Password: DemoPass123   (no two-factor)
- Username: demo_2fa    Password: DemoPass456   (set up two-factor, see below)

To try two-factor with demo_2fa: log in, open /2fa/setup, add the key to an
authenticator app (Google or Microsoft Authenticator, "enter a setup key"),
and type the 6-digit code. From then on, login asks for a code.

## Turn defences OFF for the demo (each applies to one run only)
- CSRF OFF:          CSRF=off python3 app.py
- Rate limit OFF:    RATE_LIMIT=off python3 app.py
- Two-factor OFF:    TOTP=off python3 app.py

Start normally with `python3 app.py` to turn them all ON.

## Attacker page (CSRF demo)
1. Start the app with CSRF=off, then log in at http://localhost:5000
2. In a second terminal: python3 -m http.server 8000 --directory attack
3. Open http://localhost:8000/csrf.html and click the button.
   With CSRF off a "HACKED" expense appears; with CSRF on you get Error 400.

Use localhost (not 127.0.0.1) in both addresses.

## Files
- app.py: the application
- templates/ and static/: pages and styles
- test_app.py: pytest tests (CSRF, rate limit, two-factor, ownership)
- attack/csrf.html: the fake attacker page
- .env.example: names of the secrets (copy to .env)

## Project structure

- `app.py` — Main Flask application and routes.
- `templates/` — HTML templates for the application pages.
- `static/` — Static files and styling.
- `attack/` — Attacker page used for the CSRF demonstration.
- `test_app.py` — Automated tests for application functionality and security.


## How to run

1. Create a virtual environment:
   ```bash
   python3 -m venv venv
   ```

2. Activate the virtual environment:
   ```bash
   source venv/bin/activate
   ```

3. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Copy the environment file:
   ```bash
   cp .env.example .env
   ```
   Fill in SECRET_KEY and FIELD_KEY as described in the Setup section.

5. Start the application:
   ```bash
   python3 app.py
   ```

6. Open http://localhost:5000 in your browser.