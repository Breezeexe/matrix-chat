"""Локальный сервер одной комнаты. Ключа комнаты здесь нет."""
import argparse
import base64
import os
import secrets
import sqlite3
import time
from pathlib import Path
from threading import Lock

from flask import Flask, abort, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("CHAT_DB", ROOT / "chat.sqlite3"))
app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_bytes(32), MAX_CONTENT_LENGTH=16384,
                  SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True,
                  PERMANENT_SESSION_LIFETIME=8 * 3600)
attempts = {}
lock = Lock()


def init():
    if DB.exists():
        raise SystemExit("База уже существует. Учётные записи не изменены.")
    with sqlite3.connect(DB) as conn:
        conn.executescript("""
            CREATE TABLE users(name TEXT PRIMARY KEY, hash TEXT NOT NULL);
            CREATE TABLE messages(id INTEGER PRIMARY KEY, sender TEXT NOT NULL,
                nonce TEXT UNIQUE NOT NULL, ciphertext TEXT NOT NULL);
        """)
        for i in range(1, 6):
            name, password = f"user{i}", secrets.token_urlsafe(14)
            conn.execute("INSERT INTO users VALUES (?,?)", (name, generate_password_hash(password)))
            print(name, password)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()


@app.after_request
def headers(response):
    response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})
    return response


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.post("/login")
def login():
    data = request.get_json()
    if not isinstance(data, dict):
        abort(400)
    name, password = data.get("name"), data.get("password")
    if not isinstance(name, str) or not isinstance(password, str):
        abort(400)
    ip, now = request.remote_addr, time.monotonic()
    with lock:
        recent = [t for t in attempts.get(ip, []) if now - t < 60]
        if len(recent) >= 15:
            abort(429)
        attempts[ip] = recent + [now]
    user = db().execute("SELECT hash FROM users WHERE name=?", (name,)).fetchone()
    if not user or not check_password_hash(user["hash"], password):
        abort(401)
    session.clear()
    session.permanent = True
    session["name"] = name
    return jsonify(name=name)


@app.post("/logout")
def logout():
    request.get_json()  # Только JSON, как и для остальных POST.
    session.clear()
    return "", 204


@app.route("/messages", methods=["GET", "POST"])
def messages():
    name = session.get("name")
    if not name:
        abort(401)
    if request.method == "GET":
        after = request.args.get("after", 0, type=int)
        rows = db().execute("SELECT * FROM messages WHERE id>? ORDER BY id LIMIT 100",
                            (min(max(after, 0), 2**63 - 1),))
        return jsonify(name=name, messages=[dict(row) for row in rows])

    data = request.get_json()
    if not isinstance(data, dict):
        abort(400)
    try:
        # Храним только канонический base64, не принимаем поля с открытым текстом.
        if set(data) != {"nonce", "ciphertext"}:
            abort(400)
        nonce, cipher = [base64.b64decode(data[k], validate=True) for k in ("nonce", "ciphertext")]
    except (ValueError, TypeError):
        abort(400)
    if len(nonce) != 12 or not 16 < len(cipher) <= 8208:
        abort(400)
    values = tuple(base64.b64encode(b).decode() for b in (nonce, cipher))
    try:
        db().execute("INSERT INTO messages(sender,nonce,ciphertext) VALUES (?,?,?)", (name, *values))
        db().commit()
    except sqlite3.IntegrityError:
        abort(409)
    return "", 201


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["init", "run"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"))
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "init":
        init()
    else:
        if not DB.exists():
            parser.error("Сначала выполните: python server.py init")
        if args.host not in ("localhost", "127.0.0.1", "::1") and not args.tls:
            parser.error("Для локальной сети требуются --tls CERT KEY")
        app.config["SESSION_COOKIE_SECURE"] = bool(args.tls)
        app.run(host=args.host, port=args.port, ssl_context=tuple(args.tls) if args.tls else None)
