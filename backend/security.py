"""Accounts, short-lived revocable session tokens, metadata-only storage."""
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from threading import BoundedSemaphore

# OWASP scrypt configuration: 32 MiB, p=3. Bound concurrent KDF memory
# use on the small hosting instance; retain legacy verification for migration.
_KDF_SLOTS = BoundedSemaphore(4)
_HASH_VERSION = "scrypt-v2"

def _digest(password, salt, *, legacy=False):
    with _KDF_SLOTS:
        return hashlib.scrypt(password.encode(), salt=salt,
                              n=16384 if legacy else 32768, r=8,
                              p=1 if legacy else 3, maxmem=64 * 1024 * 1024).hex()

def password_hash(password):
    salt = secrets.token_bytes(16)
    return f"{_HASH_VERSION}:{salt.hex()}:{_digest(password, salt)}"

def verify_password(password, stored):
    parts = stored.split(":") if stored else [_HASH_VERSION, "00"*16, "00"*64]
    legacy = len(parts) == 2
    if legacy:
        salt, expected = parts
    elif len(parts) == 3 and parts[0] == _HASH_VERSION:
        _, salt, expected = parts
    else:
        return False, False
    try:
        valid = hmac.compare_digest(_digest(password, bytes.fromhex(salt), legacy=legacy), expected)
    except ValueError:
        return False, False
    return bool(stored and valid), legacy

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS shield_accounts (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS shield_sessions (digest TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES shield_accounts(id) ON DELETE CASCADE, expires BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS shield_events (id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES shield_accounts(id) ON DELETE CASCADE, created BIGINT NOT NULL, kind TEXT NOT NULL, score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100), signal_count INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS shield_events_account_created ON shield_events(account_id, created)",
    "CREATE TABLE IF NOT EXISTS shield_recovery (account_id TEXT PRIMARY KEY REFERENCES shield_accounts(id) ON DELETE CASCADE, digest TEXT NOT NULL, expires BIGINT NOT NULL)",
]

class Store:
    def __init__(self, url=None):
        self.url = url or os.getenv("DATABASE_URL", "sqlite:///shield-dev.sqlite3")
        self.postgres = self.url.startswith(("postgresql://", "postgres://"))
        if not self.postgres and not self.url.startswith("sqlite:///"):
            raise ValueError("Unsupported database configuration")
        if os.getenv("SHIELD_ENV") == "production" and not self.postgres:
            raise RuntimeError("Production requires PostgreSQL")
        with self.connect() as db:
            for sql in SCHEMA: db.execute(sql)
    @contextmanager
    def connect(self):
        if self.postgres:
            import psycopg
            with psycopg.connect(self.url, connect_timeout=5) as db:
                yield Pg(db)
        else:
            path = self.url.removeprefix("sqlite:///")
            db = sqlite3.connect(path, timeout=5)
            db.execute("PRAGMA foreign_keys=ON")
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
    def register(self, username, password):
        uid = secrets.token_hex(16)
        encoded = password_hash(password)
        with self.connect() as db:
            if db.execute("SELECT id FROM shield_accounts WHERE username=?", (username,)).fetchone():
                return None
            try:
                db.execute("INSERT INTO shield_accounts VALUES(?,?,?) ON CONFLICT(username) DO NOTHING", (uid, username, encoded))
                inserted = db.execute("SELECT id FROM shield_accounts WHERE username=?", (username,)).fetchone()[0]
                return uid if inserted == uid else None
            except sqlite3.IntegrityError:
                return None
    def login(self, username, password):
        with self.connect() as db:
            row = db.execute("SELECT id,password_hash FROM shield_accounts WHERE username=?", (username,)).fetchone()
        valid, legacy = verify_password(password, row[1] if row else None)
        if not row or not valid: return None
        upgraded = password_hash(password) if legacy else None
        token = secrets.token_urlsafe(32)
        with self.connect() as db:
            # Lock the account while issuing a session; a concurrent deletion cannot
            # leave a session behind. Recheck the row after password verification.
            query = "SELECT password_hash FROM shield_accounts WHERE id=?" + (" FOR UPDATE" if self.postgres else "")
            if not self.postgres:
                db.execute("UPDATE shield_accounts SET username=username WHERE id=?", (row[0],))
            current = db.execute(query, (row[0],)).fetchone()
            if not current or current[0] != row[1]:
                return None
            if upgraded:
                db.execute("UPDATE shield_accounts SET password_hash=? WHERE id=?", (upgraded,row[0]))
            db.execute("DELETE FROM shield_sessions WHERE expires<=?", (int(time.time()),))
            db.execute("INSERT INTO shield_sessions VALUES(?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),row[0],int(time.time())+28800))
        return token
    def session(self, token):
        with self.connect() as db:
            row = db.execute("SELECT account_id FROM shield_sessions WHERE digest=? AND expires>?",(hashlib.sha256(token.encode()).hexdigest(),int(time.time()))).fetchone()
        return row[0] if row else None
    def logout(self, token):
        with self.connect() as db: db.execute("DELETE FROM shield_sessions WHERE digest=?",(hashlib.sha256(token.encode()).hexdigest(),))
    def delete_account(self, uid, password):
        with self.connect() as db:
            row = db.execute("SELECT password_hash FROM shield_accounts WHERE id=?", (uid,)).fetchone()
        valid, _ = verify_password(password, row[0] if row else None)
        if not row or not valid:
            return False
        with self.connect() as db:
            # Sessions and event rows are removed by the existing ON DELETE CASCADE.
            result = db.execute("DELETE FROM shield_accounts WHERE id=? AND password_hash=?", (uid,row[0]))
            return result.rowcount == 1

    def issue_recovery(self, uid, password):
        with self.connect() as db:
            row = db.execute("SELECT password_hash FROM shield_accounts WHERE id=?", (uid,)).fetchone()
        valid, _ = verify_password(password, row[0] if row else None)
        if not row or not valid:
            return None
        code = secrets.token_urlsafe(32)
        digest = hashlib.sha256(code.encode()).hexdigest()
        expires = int(time.time()) + 365 * 86400
        with self.connect() as db:
            if not self.postgres:
                db.execute("UPDATE shield_accounts SET username=username WHERE id=?", (uid,))
            current = db.execute("SELECT password_hash FROM shield_accounts WHERE id=?" + (" FOR UPDATE" if self.postgres else ""), (uid,)).fetchone()
            if not current or current[0] != row[0]:
                return None
            db.execute("INSERT INTO shield_recovery(account_id,digest,expires) VALUES(?,?,?) ON CONFLICT(account_id) DO UPDATE SET digest=excluded.digest,expires=excluded.expires", (uid,digest,expires))
        return code, expires

    def recover(self, username, code, new_password):
        digest = hashlib.sha256(code.encode()).hexdigest()
        with self.connect() as db:
            row = db.execute("SELECT a.id,r.digest,r.expires FROM shield_accounts a JOIN shield_recovery r ON r.account_id=a.id WHERE a.username=?", (username,)).fetchone()
        # A recovery code has 256 bits of randomness. Never run a password
        # derivation for invalid recovery codes, including nonexistent accounts.
        if not row or not hmac.compare_digest(digest,row[1]) or row[2] <= int(time.time()):
            hmac.compare_digest(digest,"0"*64)
            return False
        encoded = password_hash(new_password)
        uid = row[0]
        with self.connect() as db:
            if not self.postgres:
                db.execute("UPDATE shield_accounts SET username=username WHERE id=?", (uid,))
            account = db.execute("SELECT id FROM shield_accounts WHERE id=?" + (" FOR UPDATE" if self.postgres else ""), (uid,)).fetchone()
            if not account:
                return False
            # Atomically consume the exact code; concurrent replays cannot reset twice.
            consumed = db.execute("DELETE FROM shield_recovery WHERE account_id=? AND digest=? AND expires>?", (uid,digest,int(time.time())))
            if consumed.rowcount != 1:
                return False
            db.execute("UPDATE shield_accounts SET password_hash=? WHERE id=?", (encoded,uid))
            db.execute("DELETE FROM shield_sessions WHERE account_id=?", (uid,))
            return True

    def record(self, uid, kind, score, count):
        with self.connect() as db:
            if self.postgres: db.execute("SELECT id FROM shield_accounts WHERE id=? FOR UPDATE",(uid,))
            else: db.execute("UPDATE shield_accounts SET username=username WHERE id=?", (uid,))
            db.execute("INSERT INTO shield_events VALUES(?,?,?,?,?,?)",(secrets.token_hex(16),uid,int(time.time()),kind,score,count))
            db.execute("DELETE FROM shield_events WHERE account_id=? AND id NOT IN (SELECT id FROM shield_events WHERE account_id=? ORDER BY created DESC,id DESC LIMIT 100)", (uid,uid))
    def history(self, uid):
        with self.connect() as db:
            rows = db.execute("SELECT created,kind,score,signal_count FROM shield_events WHERE account_id=? ORDER BY created DESC,id DESC LIMIT 100",(uid,)).fetchall()
        return [dict(zip(("created","kind","score","signal_count"),r)) for r in rows]
    def clear(self, uid):
        with self.connect() as db: db.execute("DELETE FROM shield_events WHERE account_id=?",(uid,))

class Pg:
    def __init__(self, connection): self.connection = connection
    def execute(self, query, params=()): return self.connection.execute(query.replace("?","%s"), params)
