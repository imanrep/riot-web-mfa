import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .security import DATA_DIR, decrypt_json, encrypt_json, token_hash

DB_PATH = Path(DATA_DIR) / "vault.db"
_lock = threading.RLock()


@contextmanager
def connection():
    db = sqlite3.connect(DB_PATH, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init():
    with connection() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          nonce BLOB NOT NULL,
          payload BLOB NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
          token_hash TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          account_id INTEGER,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY,
          nonce BLOB NOT NULL,
          payload BLOB NOT NULL
        );
        """)


def list_accounts(limit: int | None = None, newest: bool = False):
    order = "created_at DESC" if newest else "name"
    query = f"SELECT id,name,created_at FROM accounts ORDER BY {order}"
    params: list = []
    if limit:
        query += " LIMIT ?"
        params.append(int(limit))
    with connection() as db:
        return [dict(row) for row in db.execute(query, params)]


def account_by_name(name: str):
    if not name:
        return None
    with connection() as db:
        row = db.execute(
            "SELECT * FROM accounts WHERE lower(name)=lower(?)", (name.strip(),)
        ).fetchone()
        return dict(row) if row else None


def create_account(name: str, password_encoded: str, private: dict) -> int:
    with _lock, connection() as db:
        cur = db.execute(
            "INSERT INTO accounts(name,password_hash,nonce,payload,created_at) VALUES(?,?,?,?,?)",
            (name.strip(), password_encoded, b"", b"", int(time.time())),
        )
        account_id = cur.lastrowid
        nonce, payload = encrypt_json(private, f"account:{account_id}")
        db.execute("UPDATE accounts SET nonce=?,payload=? WHERE id=?", (nonce, payload, account_id))
        return account_id


def account_row(account_id: int):
    with connection() as db:
        row = db.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
        return dict(row) if row else None


def account_private(account_id: int) -> dict | None:
    row = account_row(account_id)
    return decrypt_json(row["nonce"], row["payload"], f"account:{account_id}") if row else None


def account_by_puuid(puuid: str):
    if not puuid:
        return None
    for row in list_accounts():
        private = account_private(row["id"])
        if private and private.get("puuid") == puuid:
            return {**row, "private": private}
    return None


def update_account_private(account_id: int, private: dict):
    nonce, payload = encrypt_json(private, f"account:{account_id}")
    with connection() as db:
        db.execute(
            "UPDATE accounts SET nonce=?,payload=? WHERE id=?",
            (nonce, payload, account_id),
        )


def delete_account(account_id: int):
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE account_id=?", (account_id,))
        db.execute("DELETE FROM accounts WHERE id=?", (account_id,))


def save_session(token: str, kind: str, ttl: int, account_id: int | None = None):
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
        db.execute(
            "INSERT INTO sessions(token_hash,kind,account_id,expires_at) VALUES(?,?,?,?)",
            (token_hash(token), kind, account_id, int(time.time()) + ttl),
        )


def session(token: str, kind: str):
    if not token:
        return None
    with connection() as db:
        row = db.execute(
            "SELECT * FROM sessions WHERE token_hash=? AND kind=? AND expires_at>?",
            (token_hash(token), kind, int(time.time())),
        ).fetchone()
        return dict(row) if row else None


def revoke_session(token: str):
    with connection() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))


def set_setting(key: str, value: dict):
    nonce, payload = encrypt_json(value, f"setting:{key}")
    with connection() as db:
        db.execute("INSERT OR REPLACE INTO settings(key,nonce,payload) VALUES(?,?,?)", (key, nonce, payload))


def get_setting(key: str):
    with connection() as db:
        row = db.execute("SELECT nonce,payload FROM settings WHERE key=?", (key,)).fetchone()
    return decrypt_json(row["nonce"], row["payload"], f"setting:{key}") if row else None
