import os
import secrets
from functools import wraps

import bcrypt
import psycopg
from flask import Flask, abort, redirect, render_template, request, session, url_for

from db import connect_db

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["FLASK_SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

INVALID_CREDENTIALS = "Incorrect email or password."
DATABASE_UNAVAILABLE = "Database connection unavailable. Please try again."


@app.template_global()
def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]


@app.before_request
def validate_csrf():
    if request.method == "POST" and request.endpoint in {"login", "logout"}:
        expected = session.get("_csrf_token")
        submitted = request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(expected.encode(), submitted.encode()):
            abort(400, description="Invalid form token. Reload the page and try again.")


def login_required(view):
    @wraps(view)
    def protected_view(*args, **kwargs):
        if "student_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return protected_view


@app.get("/")
def home():
    return redirect(url_for("dashboard" if "student_id" in session else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if "student_id" in session:
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "").encode("utf-8")
    if not email or not 1 <= len(password) <= 72:
        return render_template("login.html", error=INVALID_CREDENTIALS, email=email), 401

    try:
        with connect_db() as connection:
            student = connection.execute(
                "SELECT student_id, password FROM public.students WHERE email = %s",
                (email,),
            ).fetchone()
    except (psycopg.Error, RuntimeError):
        app.logger.warning("Student login database lookup failed.")
        return render_template("login.html", error=DATABASE_UNAVAILABLE, email=email), 503

    if student:
        student_id, password_hash = student
        try:
            valid_password = bcrypt.checkpw(password, password_hash.encode("utf-8"))
        except ValueError:
            valid_password = False
        if valid_password:
            session.clear()
            session["student_id"] = student_id
            return redirect(url_for("dashboard"))

    return render_template("login.html", error=INVALID_CREDENTIALS, email=email), 401


@app.get("/dashboard")
@login_required
def dashboard():
    try:
        with connect_db() as connection:
            student = connection.execute(
                "SELECT name FROM public.students WHERE student_id = %s",
                (session["student_id"],),
            ).fetchone()
    except (psycopg.Error, RuntimeError):
        app.logger.warning("Dashboard student lookup failed.")
        return render_template("dashboard.html", error=DATABASE_UNAVAILABLE), 503

    if student is None:
        session.clear()
        return redirect(url_for("login"))

    return render_template("dashboard.html", student_name=student[0])


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.after_request
def disable_auth_page_caching(response):
    if request.endpoint in {"login", "dashboard", "logout"}:
        response.cache_control.no_store = True
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
