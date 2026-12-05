import os
import secrets
from functools import wraps

import bcrypt
import psycopg
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

from db import connect_db

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["FLASK_SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

INVALID_CREDENTIALS = "Incorrect email or password."
DATABASE_UNAVAILABLE = "Database connection unavailable. Please try again."
ARIZONA_NOW_SQL = "CURRENT_TIMESTAMP AT TIME ZONE 'America/Phoenix'"


@app.template_global()
def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]


@app.before_request
def validate_csrf():
    if request.method == "POST":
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
    student_id = session["student_id"]
    course_values = request.args.getlist("course")
    selected_course = None
    filter_error = None

    try:
        with connect_db() as connection:
            student = connection.execute(
                "SELECT name FROM public.students WHERE student_id = %s",
                (student_id,),
            ).fetchone()
            if student is None:
                session.clear()
                return redirect(url_for("login"))

            courses = connection.execute(
                """
                SELECT course_id, course_code, course_title
                FROM public.courses
                ORDER BY course_code
                """
            ).fetchall()
            course_ids = {str(course_id): course_id for course_id, _, _ in courses}
            if course_values and course_values != [""]:
                if len(course_values) == 1:
                    selected_course = course_ids.get(course_values[0])
                if selected_course is None:
                    filter_error = "Choose a valid course from the list. Showing all courses."

            enrolled_courses = connection.execute(
                """
                SELECT c.course_code, c.course_title
                FROM public.enrollments AS e
                JOIN public.courses AS c ON c.course_id = e.course_id
                WHERE e.student_id = %s
                ORDER BY c.course_code
                """,
                (student_id,),
            ).fetchall()
            sessions = connection.execute(
                f"""
                SELECT
                    ss.session_id,
                    c.course_code,
                    ss.topic,
                    organizer.name,
                    l.building,
                    l.room,
                    ss.start_time,
                    ss.end_time,
                    ss.max_participants,
                    COUNT(p.student_id) AS participant_count,
                    ss.status,
                    BOOL_OR(p.student_id = %s) AS has_joined,
                    ss.organizer_id = %s AS is_organizer,
                    EXISTS (
                        SELECT 1
                        FROM public.enrollments AS e
                        WHERE e.student_id = %s AND e.course_id = ss.course_id
                    ) AS is_enrolled,
                    ss.start_time <= {ARIZONA_NOW_SQL} AS has_started,
                    ss.course_id
                FROM public.study_sessions AS ss
                JOIN public.courses AS c ON c.course_id = ss.course_id
                JOIN public.students AS organizer ON organizer.student_id = ss.organizer_id
                JOIN public.locations AS l ON l.location_id = ss.location_id
                LEFT JOIN public.participations AS p ON p.session_id = ss.session_id
                GROUP BY ss.session_id, c.course_code, organizer.name, l.location_id
                HAVING %s::integer IS NULL OR ss.course_id = %s OR BOOL_OR(p.student_id = %s)
                ORDER BY ss.start_time, ss.session_id
                """,
                (student_id, student_id, student_id, selected_course, selected_course, student_id),
            ).fetchall()
    except (psycopg.Error, RuntimeError):
        app.logger.warning("Dashboard lookup failed.")
        return render_template("dashboard.html", error=DATABASE_UNAVAILABLE), 503

    all_sessions = [
        row for row in sessions if selected_course is None or row[15] == selected_course
    ]
    return render_template(
        "dashboard.html",
        student_name=student[0],
        sessions=sessions,
        all_sessions=all_sessions,
        courses=courses,
        selected_course=selected_course,
        filter_error=filter_error,
        enrolled_courses=enrolled_courses,
    )


@app.post("/sessions/<int:session_id>/join")
@login_required
def join_session(session_id):
    student_id = session["student_id"]
    try:
        with connect_db(read_only=False) as connection:
            study_session = connection.execute(
                """
                SELECT
                    ss.max_participants,
                    ss.status,
                    ss.start_time,
                    EXISTS (
                        SELECT 1 FROM public.enrollments AS e
                        WHERE e.student_id = %s AND e.course_id = ss.course_id
                    ) AS is_enrolled,
                    EXISTS (
                        SELECT 1 FROM public.participations AS p
                        WHERE p.student_id = %s AND p.session_id = ss.session_id
                    ) AS has_joined
                FROM public.study_sessions AS ss
                WHERE ss.session_id = %s
                FOR UPDATE
                """,
                (student_id, student_id, session_id),
            ).fetchone()

            if study_session is None:
                abort(404, description="Study session not found.")

            capacity, status, start_time, is_enrolled, has_joined = study_session
            # Check the wall clock after FOR UPDATE has finished waiting.
            (has_started,) = connection.execute(
                "SELECT %s <= (clock_timestamp() AT TIME ZONE 'America/Phoenix')",
                (start_time,),
            ).fetchone()
            if has_joined:
                flash("You have already joined this session.", "error")
            elif not is_enrolled:
                flash("You must be enrolled in this course to join its study session.", "error")
            elif status == "cancelled":
                flash("Cancelled sessions cannot be joined.", "error")
            elif has_started:
                flash("This session has already started and can no longer be joined.", "error")
            else:
                (participant_count,) = connection.execute(
                    "SELECT COUNT(*) FROM public.participations WHERE session_id = %s",
                    (session_id,),
                ).fetchone()
                if participant_count >= capacity:
                    flash("This study session is full.", "error")
                else:
                    connection.execute(
                        """
                        INSERT INTO public.participations (student_id, session_id, join_time)
                        VALUES (%s, %s, CURRENT_TIMESTAMP AT TIME ZONE 'America/Phoenix')
                        """,
                        (student_id, session_id),
                    )
                    flash("You joined the study session.", "success")
    except (psycopg.Error, RuntimeError):
        app.logger.warning("Joining study session %s failed.", session_id)
        flash(DATABASE_UNAVAILABLE, "error")

    return redirect(url_for("dashboard"))


@app.post("/sessions/<int:session_id>/leave")
@login_required
def leave_session(session_id):
    student_id = session["student_id"]
    try:
        with connect_db(read_only=False) as connection:
            study_session = connection.execute(
                "SELECT organizer_id FROM public.study_sessions WHERE session_id = %s FOR UPDATE",
                (session_id,),
            ).fetchone()
            if study_session is None:
                abort(404, description="Study session not found.")
            if study_session[0] == student_id:
                flash("The organizer cannot leave their own study session.", "error")
            else:
                removed = connection.execute(
                    """
                    DELETE FROM public.participations
                    WHERE student_id = %s AND session_id = %s
                    RETURNING student_id
                    """,
                    (student_id, session_id),
                ).fetchone()
                if removed is None:
                    flash("You have not joined this study session.", "error")
                else:
                    flash("You left the study session.", "success")
    except (psycopg.Error, RuntimeError):
        app.logger.warning("Leaving study session %s failed.", session_id)
        flash(DATABASE_UNAVAILABLE, "error")

    return redirect(url_for("dashboard"))


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.after_request
def disable_auth_page_caching(response):
    if request.endpoint in {"login", "dashboard", "logout", "join_session", "leave_session"}:
        response.cache_control.no_store = True
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
