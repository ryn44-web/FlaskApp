import re
import os
import sqlite3
from cryptography.fernet import Fernet
from werkzeug.exceptions import HTTPException
from decimal import Decimal, InvalidOperation
from datetime import date
from functools import wraps
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import pyotp

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort, g
)
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv


load_dotenv()

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("HTTPS_ONLY") == "1"



app.config["WTF_CSRF_ENABLED"] = os.getenv("CSRF", "on") != "off"
CSRFProtect(app)
app.config["RATELIMIT_ENABLED"] = os.getenv("RATE_LIMIT", "on") != "off"
limiter = Limiter(get_remote_address, app=app)
cipher = Fernet(os.environ["FIELD_KEY"])


def decrypt_row(row):
    expense = dict(row)
    expense["title"] = cipher.decrypt(expense["title"].encode()).decode()
    return expense
DATABASE = os.path.join(app.root_path, "expenses.db")

CATEGORIES = [
    "Food", "Transport", "Shopping",
    "Education", "Bills", "Health", "Other"
]


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()

    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            amount INTEGER NOT NULL CHECK(amount > 0),
            category TEXT NOT NULL,
            expense_date TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    """)

    db.commit()


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


@app.template_filter("money")
def money(value):
    return f"{Decimal(value) / 100:,.2f}"


def validate_expense():
    title = request.form.get("title", "").strip()
    category = request.form.get("category", "")
    expense_date = request.form.get("expense_date", "")

    if not title or len(title) > 100:
        raise ValueError("Enter a valid expense title.")

    if category not in CATEGORIES:
        raise ValueError("Select a valid category.")

    try:
        amount = Decimal(request.form.get("amount", ""))

        if not amount.is_finite():
            raise ValueError()

        if amount <= 0 or amount > 1000000:
            raise ValueError()

        if amount != amount.quantize(Decimal("0.01")):
            raise ValueError()

        amount_cents = int(amount * 100)

    except (InvalidOperation, ValueError):
        raise ValueError(
            "Enter a valid positive amount with up to two decimal places."
        )

    try:
        expense_date = date.fromisoformat(expense_date).isoformat()
    except ValueError:  
        raise ValueError("Enter a valid date.")

    return cipher.encrypt(title.encode()).decode(), amount_cents, category, expense_date


# Route 1: Homepage

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/health")
def health():
    return "ok"


# Route 2: Registration

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not 3 <= len(username) <= 30:
            flash("Username must contain 3 to 30 characters.", "error")
            return render_template("register.html")

        if not re.fullmatch(r"[A-Za-z0-9_]+", username):
            flash("Use only letters, numbers and underscores.", "error")
            return render_template("register.html")

        if not 8 <= len(password) <= 128:
            flash("Password must contain 8 to 128 characters.", "error")
            return render_template("register.html")

        db = get_db()

        try:
            cursor = db.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (
                    username,
                    generate_password_hash(
                        password,
                        method="pbkdf2:sha256:600000"
                    )
                )
            )

            db.commit()

        except sqlite3.IntegrityError:
            flash("Username is already taken.", "error")
            return render_template("register.html")

        # Automatically log in the new user

        session.clear()
        session["user_id"] = cursor.lastrowid
        session["username"] = username

        flash(f"Welcome, {username}!", "success")

        return redirect(url_for("dashboard"))

    return render_template("register.html")


# Route 3: Login

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user and check_password_hash(user["password"], password):

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            flash(
                f"Welcome back, {user['username']}!",
                "success"
            )

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# Route 4: Logout

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# Route 5: Dashboard

@app.route("/dashboard")
@login_required
def dashboard():

    db = get_db()

    summary = db.execute(
        """
        SELECT COALESCE(SUM(amount), 0) AS total,
               COUNT(*) AS count
        FROM expenses
        WHERE user_id = ?
        """,
        (session["user_id"],)
    ).fetchone()

    categories = db.execute(
        """
        SELECT category, SUM(amount) AS total
        FROM expenses
        WHERE user_id = ?
        GROUP BY category
        ORDER BY total DESC
        """,
        (session["user_id"],)
    ).fetchall()

    return render_template(
        "dashboard.html",
        summary=summary,
        categories=categories
    )


# Route 6: Expense History

@app.route("/expenses")
@login_required
def expenses():

    records = get_db().execute(
        """
        SELECT * FROM expenses
        WHERE user_id = ?
        ORDER BY expense_date DESC, id DESC
        """,
        (session["user_id"],)
    ).fetchall()
    records = [decrypt_row(row) for row in records]
    return render_template(
        "expenses.html",
        expenses=records
    )


# Route 7: Add Expense

@app.route("/expenses/add", methods=["GET", "POST"])
@login_required
def add_expense():

    if request.method == "POST":

        try:
            title, amount, category, expense_date = validate_expense()

            db = get_db()

            db.execute(
                """
                INSERT INTO expenses
                (user_id, title, amount, category, expense_date)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    session["user_id"],
                    title,
                    amount,
                    category,
                    expense_date
                )
            )

            db.commit()

            flash("Expense added successfully.", "success")

            return redirect(url_for("expenses"))

        except ValueError as error:
            flash(str(error), "error")

    return render_template(
        "expense_form.html",
        expense=None,
        categories=CATEGORIES,
        today=date.today().isoformat()
    )


# Route 8: Edit Expense

@app.route("/expenses/edit/<int:expense_id>", methods=["GET", "POST"])
@login_required
def edit_expense(expense_id):

    db = get_db()

    expense = db.execute(
        """
        SELECT * FROM expenses
        WHERE id = ? AND user_id = ?
        """,
        (expense_id, session["user_id"])
    ).fetchone()

    if expense is None:
        abort(404)
    expense = decrypt_row(expense)
    if request.method == "POST":

        try:
            title, amount, category, expense_date = validate_expense()

            db.execute(
                """
                UPDATE expenses
                SET title = ?,
                    amount = ?,
                    category = ?,
                    expense_date = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    title,
                    amount,
                    category,
                    expense_date,
                    expense_id,
                    session["user_id"]
                )
            )

            db.commit()

            flash("Expense updated successfully.", "success")

            return redirect(url_for("expenses"))

        except ValueError as error:
            flash(str(error), "error")

    return render_template(
        "expense_form.html",
        expense=expense,
        categories=CATEGORIES,
        today=date.today().isoformat()
    )


# Route 9: Delete Expense

@app.route("/expenses/delete/<int:expense_id>", methods=["POST"])
@login_required
def delete_expense(expense_id):

    db = get_db()

    result = db.execute(
        """
        DELETE FROM expenses
        WHERE id = ? AND user_id = ?
        """,
        (expense_id, session["user_id"])
    )

    if result.rowcount == 0:
        abort(404)

    db.commit()

    flash("Expense deleted successfully.", "success")

    return redirect(url_for("expenses"))

@app.errorhandler(Exception)
def handle_error(error):
    code = error.code if isinstance(error, HTTPException) else 500
    app.logger.warning(
        "Error %s on %s (%s)", code, request.path, type(error).__name__
    )
    return render_template("error.html", code=code), code





with app.app_context():
    get_db().execute(
        "CREATE TABLE IF NOT EXISTS totp (user_id INTEGER PRIMARY KEY, secret TEXT NOT NULL)"
    )
    get_db().commit()


def get_secret():
    row = get_db().execute(
        "SELECT secret FROM totp WHERE user_id = ?", (session["user_id"],)
    ).fetchone()
    return cipher.decrypt(row["secret"].encode()).decode() if row else None


@app.before_request
def require_code():
    if os.getenv("TOTP", "on") == "off" or "user_id" not in session:
        return
    if request.endpoint in ("verify_2fa", "logout", "static"):
        return
    if get_secret() and not session.get("otp_ok"):
        return redirect(url_for("verify_2fa"))


@app.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def setup_2fa():
    if get_secret():
        abort(403)
    secret = session.get("new_secret") or pyotp.random_base32()
    session["new_secret"] = secret
    message = ""
    if request.method == "POST":
        if pyotp.TOTP(secret).verify(request.form.get("code", "")):
            get_db().execute(
                "INSERT INTO totp (user_id, secret) VALUES (?, ?)",
                (session["user_id"], cipher.encrypt(secret.encode()).decode())
            )
            get_db().commit()
            session.pop("new_secret")
            session["otp_ok"] = True
            return redirect(url_for("dashboard"))
        message = "Wrong code, try again."
    return render_template("code.html", secret=secret, message=message)


@app.route("/2fa/verify", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
@login_required
def verify_2fa():
    secret = get_secret()
    if not secret:
        return redirect(url_for("dashboard"))
    message = ""
    if request.method == "POST":
        if pyotp.TOTP(secret).verify(request.form.get("code", "")):
            session["otp_ok"] = True
            return redirect(url_for("dashboard"))
        message = "Wrong code, try again."
    return render_template("code.html", secret=None, message=message)
    
# Initialize the database

with app.app_context():
    init_db()


# Run the application

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
