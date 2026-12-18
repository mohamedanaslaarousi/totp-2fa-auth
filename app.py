import base64
import hashlib
import io
import os
import re
import secrets
import sqlite3
import time

import pyotp
import qrcode
from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-production")

DATABASE = os.environ.get("DATABASE", "auth.db")
MAX_FAILED = 5
LOCK_SECONDS = 300


def get_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    db = get_db()
    db.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        totp_secret TEXT,
        totp_enabled INTEGER DEFAULT 0,
        failed_attempts INTEGER DEFAULT 0,
        locked_until REAL DEFAULT 0)""")
    db.execute("""CREATE TABLE IF NOT EXISTS backup_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        code_hash TEXT NOT NULL,
        used INTEGER DEFAULT 0)""")
    db.commit()
    db.close()


def get_user(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    db.close()
    return user


def get_user_by_name(username):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    db.close()
    return user


def hash_code(code):
    code = code.replace("-", "").replace(" ", "").lower()
    return hashlib.sha256(code.encode()).hexdigest()


def add_failure(user):
    attempts = user["failed_attempts"] + 1
    locked_until = 0
    if attempts >= MAX_FAILED:
        attempts = 0
        locked_until = time.time() + LOCK_SECONDS
    db = get_db()
    db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
               (attempts, locked_until, user["id"]))
    db.commit()
    db.close()


def clear_failures(user_id):
    db = get_db()
    db.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (user_id,))
    db.commit()
    db.close()


def use_backup_code(user_id, code):
    db = get_db()
    row = db.execute("SELECT id FROM backup_codes WHERE user_id = ? AND code_hash = ? AND used = 0",
                     (user_id, hash_code(code))).fetchone()
    if row is None:
        db.close()
        return False
    db.execute("UPDATE backup_codes SET used = 1 WHERE id = ?", (row["id"],))
    db.commit()
    db.close()
    return True


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        password = request.form["password"]
        confirm = request.form["confirm"]

        if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
            flash("Username must be 3-32 characters (letters, numbers, underscore).")
        elif len(password) < 10:
            flash("Password must be at least 10 characters.")
        elif password != confirm:
            flash("Passwords do not match.")
        elif get_user_by_name(username) is not None:
            flash("That username is taken.")
        else:
            db = get_db()
            db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                       (username, generate_password_hash(password)))
            db.commit()
            db.close()
            flash("Account created. You can log in now.")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        password = request.form["password"]
        user = get_user_by_name(username)

        if user is None:
            flash("Wrong username or password.")
            return render_template("login.html")
        if user["locked_until"] > time.time():
            flash("Account locked for a few minutes. Try again later.")
            return render_template("login.html")
        if not check_password_hash(user["password_hash"], password):
            add_failure(user)
            flash("Wrong username or password.")
            return render_template("login.html")

        clear_failures(user["id"])
        session.clear()
        if user["totp_enabled"]:
            session["pending_user"] = user["id"]
            session["pending_time"] = time.time()
            return redirect(url_for("verify"))
        session["user_id"] = user["id"]
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/verify", methods=["GET", "POST"])
def verify():
    user_id = session.get("pending_user")
    if user_id is None or time.time() - session.get("pending_time", 0) > 300:
        session.clear()
        return redirect(url_for("login"))
    user = get_user(user_id)

    if request.method == "POST":
        if user["locked_until"] > time.time():
            flash("Account locked for a few minutes. Try again later.")
            return render_template("verify.html")
        code = request.form["code"].strip()
        totp = pyotp.TOTP(user["totp_secret"])
        if (re.fullmatch(r"\d{6}", code) and totp.verify(code, valid_window=1)) or use_backup_code(user_id, code):
            clear_failures(user_id)
            session.clear()
            session["user_id"] = user_id
            return redirect(url_for("dashboard"))
        add_failure(user)
        flash("Invalid code.")
    return render_template("verify.html")


@app.route("/2fa/setup", methods=["GET", "POST"])
def setup_2fa():
    if "user_id" not in session:
        return redirect(url_for("login"))
    user = get_user(session["user_id"])
    if user["totp_enabled"]:
        flash("Two-factor authentication is already on.")
        return redirect(url_for("dashboard"))

    if "new_secret" not in session:
        session["new_secret"] = pyotp.random_base32()
    secret = session["new_secret"]
    totp = pyotp.TOTP(secret)

    if request.method == "POST":
        code = request.form["code"].strip()
        if re.fullmatch(r"\d{6}", code) and totp.verify(code, valid_window=1):
            codes = [secrets.token_hex(4) for i in range(8)]
            db = get_db()
            db.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?",
                       (secret, user["id"]))
            for c in codes:
                db.execute("INSERT INTO backup_codes (user_id, code_hash) VALUES (?, ?)",
                           (user["id"], hash_code(c)))
            db.commit()
            db.close()
            session.pop("new_secret")
            shown = [c[:4] + "-" + c[4:] for c in codes]
            return render_template("backup_codes.html", codes=shown)
        flash("That code was not correct. Try again with the current code.")

    uri = totp.provisioning_uri(name=user["username"], issuer_name="TOTP Demo")
    buffer = io.BytesIO()
    qrcode.make(uri).save(buffer, format="PNG")
    qr = base64.b64encode(buffer.getvalue()).decode()
    return render_template("setup_2fa.html", secret=secret, qr=qr)


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=get_user(session["user_id"]))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


init_db()

if __name__ == "__main__":
    app.run()
