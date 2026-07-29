import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "tkb.db")
DEFAULT_TIMEZONE = "Asia/Bangkok"  # GMT+7

app = Flask(__name__, static_folder="static", template_folder="templates")


def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
    return db


@app.teardown_appcontext
def close_db(_exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            timezone TEXT NOT NULL DEFAULT 'Asia/Bangkok'
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            time TEXT NOT NULL,
            label TEXT NOT NULL,
            days TEXT NOT NULL DEFAULT '0,1,2,3,4,5,6',
            enabled INTEGER NOT NULL DEFAULT 1
        );
        """
    )
    db.commit()
    db.close()


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        if not token:
            return jsonify(error="missing token"), 401
        row = get_db().execute(
            "SELECT users.id, users.username, users.timezone FROM sessions "
            "JOIN users ON users.id = sessions.user_id WHERE sessions.token = ?",
            (token,),
        ).fetchone()
        if row is None:
            return jsonify(error="invalid or expired token"), 401
        g.user = row
        return fn(*args, **kwargs)

    return wrapper


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")


def validate_days(days):
    if not isinstance(days, list) or not days:
        return None
    try:
        cleaned = sorted({int(d) for d in days if 0 <= int(d) <= 6})
    except (TypeError, ValueError):
        return None
    return cleaned or None


def validate_time(value):
    if not isinstance(value, str) or not re.match(r"^([01]\d|2[0-3]):([0-5]\d)$", value):
        return False
    return True


# ---- static frontend ----


@app.get("/")
def index():
    return send_from_directory(app.template_folder, "index.html")


# ---- auth ----


@app.post("/api/signup")
def signup():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    timezone = (data.get("timezone") or DEFAULT_TIMEZONE).strip()

    if not USERNAME_RE.match(username):
        return jsonify(error="username must be 3-30 characters (letters, numbers, _ . -)"), 400
    if len(password) < 4:
        return jsonify(error="password must be at least 4 characters"), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing:
        return jsonify(error="username already taken"), 409

    password_hash = generate_password_hash(password)
    cur = db.execute(
        "INSERT INTO users (username, password_hash, timezone) VALUES (?, ?, ?)",
        (username, password_hash, timezone),
    )
    db.commit()
    user_id = cur.lastrowid

    token = secrets.token_hex(32)
    db.execute("INSERT INTO sessions (token, user_id) VALUES (?, ?)", (token, user_id))
    db.commit()

    return jsonify(token=token, username=username, timezone=timezone)


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    db = get_db()
    row = db.execute(
        "SELECT id, password_hash, timezone FROM users WHERE username = ?", (username,)
    ).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        return jsonify(error="invalid username or password"), 401

    token = secrets.token_hex(32)
    db.execute("INSERT INTO sessions (token, user_id) VALUES (?, ?)", (token, row["id"]))
    db.commit()

    return jsonify(token=token, username=username, timezone=row["timezone"])


@app.post("/api/logout")
@require_auth
def logout():
    auth = request.headers.get("Authorization", "")
    token = auth[7:]
    db = get_db()
    db.execute("DELETE FROM sessions WHERE token = ?", (token,))
    db.commit()
    return jsonify(ok=True)


# ---- account ----


@app.get("/api/account")
@require_auth
def get_account():
    return jsonify(username=g.user["username"], timezone=g.user["timezone"])


@app.put("/api/account")
@require_auth
def update_account():
    data = request.get_json(silent=True) or {}
    timezone = (data.get("timezone") or "").strip()
    if not timezone:
        return jsonify(error="timezone is required"), 400
    db = get_db()
    db.execute("UPDATE users SET timezone = ? WHERE id = ?", (timezone, g.user["id"]))
    db.commit()
    return jsonify(username=g.user["username"], timezone=timezone)


# ---- events ----


def serialize_event(row):
    return {
        "id": row["id"],
        "time": row["time"],
        "label": row["label"],
        "days": [int(d) for d in row["days"].split(",")] if row["days"] else [],
        "enabled": bool(row["enabled"]),
    }


@app.get("/api/events")
@require_auth
def list_events():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM events WHERE user_id = ? ORDER BY time ASC", (g.user["id"],)
    ).fetchall()
    return jsonify(events=[serialize_event(r) for r in rows])


@app.post("/api/events")
@require_auth
def create_event():
    data = request.get_json(silent=True) or {}
    time_value = data.get("time")
    label = (data.get("label") or "").strip()
    days = validate_days(data.get("days", [0, 1, 2, 3, 4, 5, 6]))
    enabled = bool(data.get("enabled", True))

    if not validate_time(time_value):
        return jsonify(error="time must be in HH:MM 24h format"), 400
    if not label:
        return jsonify(error="label is required"), 400
    if days is None:
        return jsonify(error="days must be a non-empty list of integers 0-6"), 400

    db = get_db()
    cur = db.execute(
        "INSERT INTO events (user_id, time, label, days, enabled) VALUES (?, ?, ?, ?, ?)",
        (g.user["id"], time_value, label, ",".join(str(d) for d in days), int(enabled)),
    )
    db.commit()
    row = db.execute("SELECT * FROM events WHERE id = ?", (cur.lastrowid,)).fetchone()
    return jsonify(serialize_event(row)), 201


def get_owned_event(event_id):
    db = get_db()
    return db.execute(
        "SELECT * FROM events WHERE id = ? AND user_id = ?", (event_id, g.user["id"])
    ).fetchone()


@app.put("/api/events/<int:event_id>")
@require_auth
def update_event(event_id):
    existing = get_owned_event(event_id)
    if existing is None:
        return jsonify(error="event not found"), 404

    data = request.get_json(silent=True) or {}
    time_value = data.get("time", existing["time"])
    label = (data.get("label", existing["label"]) or "").strip()
    days = validate_days(data.get("days", [int(d) for d in existing["days"].split(",")]))
    enabled = bool(data.get("enabled", bool(existing["enabled"])))

    if not validate_time(time_value):
        return jsonify(error="time must be in HH:MM 24h format"), 400
    if not label:
        return jsonify(error="label is required"), 400
    if days is None:
        return jsonify(error="days must be a non-empty list of integers 0-6"), 400

    db = get_db()
    db.execute(
        "UPDATE events SET time = ?, label = ?, days = ?, enabled = ? WHERE id = ?",
        (time_value, label, ",".join(str(d) for d in days), int(enabled), event_id),
    )
    db.commit()
    row = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    return jsonify(serialize_event(row))


@app.delete("/api/events/<int:event_id>")
@require_auth
def delete_event(event_id):
    existing = get_owned_event(event_id)
    if existing is None:
        return jsonify(error="event not found"), 404
    db = get_db()
    db.execute("DELETE FROM events WHERE id = ?", (event_id,))
    db.commit()
    return jsonify(ok=True)


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=True)
