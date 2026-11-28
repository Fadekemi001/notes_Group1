"""Secure Notes: first-party REST API, SQLite storage, and encrypted note contents."""
import hashlib
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
TOKEN_SECONDS = 12 * 60 * 60
MAX_NOTES = 200
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def create_app(db_path: str | Path | None = None, encryption_key: str | None = None) -> FastAPI:
    database_url = os.environ.get("NOTES_DATABASE_URL") or os.environ.get("DATABASE_URL")
    use_postgres = bool(database_url and database_url.startswith(("postgres://", "postgresql://")))
    if os.environ.get("VERCEL") and not use_postgres:
        raise RuntimeError("Set NOTES_DATABASE_URL to a persistent PostgreSQL connection string on Vercel.")
    database = Path(db_path or os.environ.get("NOTES_DB_PATH", ROOT / "secure_notes.db"))
    key = encryption_key or os.environ.get("NOTES_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError(
            "NOTES_ENCRYPTION_KEY is required. Generate with: "
            "python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\""
        )
    try:
        fernet = Fernet(key.encode())
    except (ValueError, TypeError) as exc:
        raise RuntimeError("Invalid NOTES_ENCRYPTION_KEY") from exc

    if not use_postgres:
        database.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect():
        if use_postgres:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("Install psycopg to use PostgreSQL: pip install 'psycopg[binary]'") from exc
            connection = psycopg.connect(database_url, row_factory=dict_row)
        else:
            connection = sqlite3.connect(database, timeout=15)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def execute(db, statement: str, parameters: tuple = ()):
        if use_postgres:
            statement = statement.replace("?", "%s")
        return db.execute(statement, parameters)

    if use_postgres:
        schema = """
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notes (
            id SERIAL PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title_ciphertext BYTEA NOT NULL,
            body_ciphertext BYTEA NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id);
        """
        with connect() as db:
            for statement in schema.split(";"):
                if statement.strip():
                    db.execute(statement)
    else:
        with connect() as db:
            db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title_ciphertext BLOB NOT NULL,
            body_ciphertext BLOB NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id);
        """)

    app = FastAPI(
        title="Secure Notes — Custom API",
        version="1.0.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )
    app.state.connect = connect

    class Credentials(BaseModel):
        email: str = Field(min_length=5, max_length=254)
        password: str = Field(min_length=12, max_length=128)

    class NoteInput(BaseModel):
        title: str = Field(min_length=1, max_length=120)
        body: str = Field(default="", max_length=10000)

    # Authentication, tokens and note ownership are fully implemented here.
    def issue_token(user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with connect() as db:
            execute(db, "DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
            execute(db, "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                    (token_hash, user_id, int(time.time()) + TOKEN_SECONDS))
        return token

    def current_user(authorization: Annotated[str | None, Header()] = None) -> int:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
        token = authorization[7:]
        if len(token) > 200 or len(token) < 32:
            raise HTTPException(401, "Invalid or expired session")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with connect() as db:
            row = execute(db, "SELECT user_id FROM sessions WHERE token_hash=? AND expires_at > ?",
                          (token_hash, int(time.time()))).fetchone()
        if not row:
            raise HTTPException(401, "Invalid or expired session")
        return row["user_id"]

    def encode(value: str) -> bytes:
        return fernet.encrypt(value.encode("utf-8"))

    def decode(value: bytes) -> str:
        try:
            return fernet.decrypt(value).decode("utf-8")
        except InvalidToken:
            raise HTTPException(500, "Stored note cannot be decrypted. Check encryption key.")

    def render_note(row: sqlite3.Row) -> dict:
        return {"id": row["id"], "title": decode(row["title_ciphertext"]),
                "body": decode(row["body_ciphertext"]), "created_at": row["created_at"],
                "updated_at": row["updated_at"]}

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if request.url.path == "/api/docs":
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
                "frame-ancestors 'none'; form-action 'self'"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            )
        return response

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.post("/api/auth/register", status_code=201)
    def register(data: Credentials):
        email = data.email.strip().lower()
        if not EMAIL_RE.fullmatch(email):
            raise HTTPException(422, "Enter a valid email")
        password_hash = PASSWORD_HASHER.hash(data.password)
        with connect() as db:
            try:
                execute(db, "INSERT INTO users(email,password_hash) VALUES (?,?)", (email, password_hash))
            except sqlite3.IntegrityError:
                raise HTTPException(409, "Account already exists")
            except Exception as exc:
                if use_postgres and getattr(exc, "sqlstate", None) == "23505":
                    raise HTTPException(409, "Account already exists") from exc
                raise
            user_id = execute(db, "SELECT id FROM users WHERE email=?", (email,)).fetchone()["id"]
        return {"token": issue_token(user_id), "token_type": "bearer", "expires_in": TOKEN_SECONDS}

    @app.post("/api/auth/login")
    def login(data: Credentials):
        with connect() as db:
            row = execute(db, "SELECT id,password_hash FROM users WHERE email=?",
                          (data.email.strip().lower(),)).fetchone()
        if not row:
            # Reduce timing difference between nonexistent and existing accounts.
            PASSWORD_HASHER.hash(data.password)
            raise HTTPException(401, "Invalid email or password")
        try:
            PASSWORD_HASHER.verify(row["password_hash"], data.password)
        except (VerifyMismatchError, VerificationError):
            raise HTTPException(401, "Invalid email or password")
        return {"token": issue_token(row["id"]), "token_type": "bearer", "expires_in": TOKEN_SECONDS}

    @app.post("/api/auth/logout", status_code=204)
    def logout(authorization: Annotated[str | None, Header()] = None, user_id: int = Depends(current_user)):
        token_hash = hashlib.sha256(authorization[7:].encode()).hexdigest()
        with connect() as db:
            execute(db, "DELETE FROM sessions WHERE token_hash=? AND user_id=?", (token_hash, user_id))

    @app.get("/api/notes")
    def list_notes(user_id: int = Depends(current_user)):
        with connect() as db:
            rows = execute(db, "SELECT * FROM notes WHERE user_id=? ORDER BY updated_at DESC, id DESC",
                           (user_id,)).fetchall()
        return [render_note(row) for row in rows]

    @app.get("/api/notes/search")
    def search_notes(q: str = Query(min_length=1, max_length=120), user_id: int = Depends(current_user)):
        query = q.strip().casefold()
        if not query:
            raise HTTPException(422, "Search query cannot be blank")
        with connect() as db:
            rows = execute(db, "SELECT * FROM notes WHERE user_id=? ORDER BY updated_at DESC, id DESC",
                           (user_id,)).fetchall()
        return [note for note in (render_note(row) for row in rows)
                if query in note["title"].casefold() or query in note["body"].casefold()]

    @app.get("/api/notes/summary")
    def notes_summary(user_id: int = Depends(current_user)):
        with connect() as db:
            rows = execute(db, "SELECT * FROM notes WHERE user_id=? ORDER BY updated_at DESC, id DESC",
                           (user_id,)).fetchall()
        notes = [render_note(row) for row in rows]
        return {
            "note_count": len(notes),
            "total_characters": sum(len(note["title"]) + len(note["body"]) for note in notes),
            "latest_updated_at": notes[0]["updated_at"] if notes else None,
        }

    @app.post("/api/notes", status_code=201)
    def create_note(note: NoteInput, user_id: int = Depends(current_user)):
        if not note.title.strip():
            raise HTTPException(422, "Title cannot be blank")
        with connect() as db:
            count = execute(db, "SELECT COUNT(*) AS count FROM notes WHERE user_id=?",
                            (user_id,)).fetchone()["count"]
            if count >= MAX_NOTES:
                raise HTTPException(409, "Note limit reached")
            cur = execute(db, "INSERT INTO notes(user_id,title_ciphertext,body_ciphertext) VALUES (?,?,?) RETURNING id",
                          (user_id, encode(note.title.strip()), encode(note.body)))
            note_id = cur.fetchone()["id"]
            row = execute(db, "SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
        return render_note(row)

    @app.get("/api/notes/{note_id}")
    def get_note(note_id: int, user_id: int = Depends(current_user)):
        with connect() as db:
            row = execute(db, "SELECT * FROM notes WHERE id=? AND user_id=?", (note_id, user_id)).fetchone()
        if not row:
            raise HTTPException(404, "Note not found")
        return render_note(row)

    @app.put("/api/notes/{note_id}")
    def update_note(note_id: int, note: NoteInput, user_id: int = Depends(current_user)):
        if not note.title.strip():
            raise HTTPException(422, "Title cannot be blank")
        with connect() as db:
            cur = execute(db, "UPDATE notes SET title_ciphertext=?, body_ciphertext=?, updated_at=CURRENT_TIMESTAMP "
                              "WHERE id=? AND user_id=?", (encode(note.title.strip()), encode(note.body), note_id, user_id))
            if cur.rowcount == 0:
                raise HTTPException(404, "Note not found")
            row = execute(db, "SELECT * FROM notes WHERE id=? AND user_id=?", (note_id, user_id)).fetchone()
        return render_note(row)

    @app.delete("/api/notes/{note_id}", status_code=204)
    def delete_note(note_id: int, user_id: int = Depends(current_user)):
        with connect() as db:
            cur = execute(db, "DELETE FROM notes WHERE id=? AND user_id=?", (note_id, user_id))
            if cur.rowcount == 0:
                raise HTTPException(404, "Note not found")

    return app


# Use the factory to allow isolated tests. Environment key must exist before launching.
if os.environ.get("NOTES_ENCRYPTION_KEY"):
    app = create_app()
