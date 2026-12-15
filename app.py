import os
import psycopg2
import psycopg2.extras
from functools import wraps
from flask import (Flask, render_template, request, redirect,
                   url_for, session, flash)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")
INSTRUCTOR_CODE = os.environ.get("INSTRUCTOR_CODE", "CHANGE_ME")


def get_db():
    return psycopg2.connect(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=os.environ.get("DB_PORT", "5432"),
        dbname=os.environ.get("DB_NAME", "noticeboard"),
        user=os.environ.get("DB_USER", "nbuser"),
        password=os.environ.get("DB_PASSWORD", ""),
        connect_timeout=3,
    )


def ensure_schema():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            password_hash TEXT NOT NULL)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS announcements (
            id SERIAL PRIMARY KEY, title VARCHAR(200) NOT NULL,
            body TEXT NOT NULL, course VARCHAR(100), author VARCHAR(50),
            created_at TIMESTAMP DEFAULT NOW())""")
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(20) NOT NULL DEFAULT 'instructor'")
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(100)")
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(120)")
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT NOW()")
        conn.commit()
        conn.close()
    except Exception as e:
        print("schema check skipped:", e)


ensure_schema()


def instructor_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if session.get("role") != "instructor":
            flash("Instructor access only. Please log in as an instructor.")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


@app.route("/")
def index():
    conn = get_db()
    cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute("SELECT * FROM announcements ORDER BY created_at DESC")
    items = cur.fetchall()
    conn.close()
    return render_template("index.html", items=items)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT password_hash, role FROM users WHERE username=%s",
                    (request.form["username"],))
        row = cur.fetchone()
        conn.close()
        if row and check_password_hash(row[0], request.form["password"]):
            session["user"] = request.form["username"]
            session["role"] = row[1]
            return redirect(url_for("index"))
        flash("Invalid username or password")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        role = request.form.get("role", "student")
        if role not in ("student", "instructor"):
            role = "student"
        if len(username) < 3 or len(password) < 6:
            flash("Username needs 3+ characters and password 6+ characters")
        elif role == "instructor" and request.form.get("code", "") != INSTRUCTOR_CODE:
            flash("Invalid instructor access code")
        else:
            conn = get_db()
            cur = conn.cursor()
            try:
                cur.execute(
                    "INSERT INTO users (username, password_hash, role, full_name, email) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (username, generate_password_hash(password), role, full_name, email))
                conn.commit()
                flash("Account created. You can log in now.", "ok")
                return redirect(url_for("login"))
            except psycopg2.IntegrityError:
                conn.rollback()
                flash("Username already exists")
            finally:
                conn.close()
    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/users")
@instructor_required
def users():
    conn = get_db()
    cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute("SELECT username, full_name, email, role, created_at FROM users ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return render_template("users.html", rows=rows)


@app.route("/add", methods=["GET", "POST"])
@instructor_required
def add():
    if request.method == "POST":
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO announcements (title, body, course, author) "
            "VALUES (%s, %s, %s, %s)",
            (request.form["title"], request.form["body"],
             request.form.get("course", ""), session["user"]))
        conn.commit()
        conn.close()
        return redirect(url_for("index"))
    return render_template("add.html")


@app.route("/delete/<int:ann_id>", methods=["POST"])
@instructor_required
def delete(ann_id):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM announcements WHERE id=%s", (ann_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("index"))


@app.route("/health")
def health():
    return "ok", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
