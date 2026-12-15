import os
from werkzeug.security import generate_password_hash
from app import get_db

conn = get_db()
cur = conn.cursor()
with open("schema.sql") as f:
    cur.execute(f.read())
user = os.environ.get("ADMIN_USER", "instructor")
pw = os.environ.get("ADMIN_PASSWORD", "CHANGE_ME")
cur.execute(
    "INSERT INTO users (username, password_hash) VALUES (%s, %s) "
    "ON CONFLICT (username) DO NOTHING",
    (user, generate_password_hash(pw)))
conn.commit()
conn.close()
print("Database initialised. Instructor:", user)
