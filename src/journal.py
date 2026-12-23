"""Opt-in encrypted D1 backing for the small, shared ScanPay SQLite ledger.

Every operation starts from the authoritative revision. Publication is a
conditional SQL update. A lost acknowledgement must never trigger an automatic
second payment, a new empty database or a write to a local fallback.
"""

from __future__ import annotations

import base64
import os
import re
import secrets
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

import httpx

FIELDS = ("ACCOUNT", "DATABASE", "TOKEN", "KEY")
MAX_IMAGE = 1_300_000  # base64, nonce, tag and metadata fit one D1 row
RESERVE = 131_072
CREATE = """CREATE TABLE IF NOT EXISTS scanpay_state (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  revision INTEGER NOT NULL CHECK(revision>0),
  sealed TEXT NOT NULL
)"""
SEED = "INSERT INTO scanpay_state VALUES(1,1,?) RETURNING revision"
READ = "SELECT revision,sealed FROM scanpay_state WHERE singleton=1"
SWAP = """UPDATE scanpay_state SET revision=revision+1,sealed=?
          WHERE singleton=1 AND revision=CAST(? AS INTEGER) RETURNING revision"""
TABLES = {"payments", "scans", "session_vouchers", "trust_epoch", "trust_orders"}


class Unavailable(sqlite3.OperationalError):
    def __init__(self):
        super().__init__("Order journal unavailable. Reconcile before retrying.")


def enabled():
    mode = os.getenv("SCANPAY_LEDGER_BACKEND", "auto")
    if mode not in {"auto", "local", "d1"}:
        raise Unavailable()
    present = any(name.startswith("SCANPAY_D1_") for name in os.environ)
    if mode == "local" and present:
        raise Unavailable()
    return mode == "d1" or present


def settings():
    """Reject partial configuration and keep all secrets out of diagnostics."""
    account, database, token, key = (
        os.getenv("SCANPAY_D1_" + name, "") for name in FIELDS
    )
    if not (
        re.fullmatch("[a-f0-9]{32}", account)
        and re.fullmatch("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}", database)
        and re.fullmatch("[A-Za-z0-9_.~-]{32,256}", token)
        and re.fullmatch("[a-fA-F0-9]{64}", key)
    ):
        raise Unavailable()
    return account, database, token, bytes.fromhex(key)


def query(sql, params=()):
    account, database, token, _ = settings()
    url = f"https://api.cloudflare.com/client/v4/accounts/{account}/d1/database/{database}/query"
    try:
        with httpx.Client(timeout=6, trust_env=False, follow_redirects=False) as client:
            reply = client.post(
                url,
                headers={"Authorization": "Bearer " + token},
                json={"sql": sql, "params": list(params)},
            )
            reply.raise_for_status()
            body = reply.json()
        (statement,) = body["result"]
        if (
            body["success"] is not True
            or statement["success"] is not True
            or not isinstance(statement["results"], list)
        ):
            raise Unavailable()
        return statement["results"]
    except (httpx.HTTPError, ValueError, TypeError, KeyError, OSError):
        raise Unavailable() from None


def _cipher(revision):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    _, database, _, key = settings()
    return AESGCM(key), f"scanpay-v1/{database}/{revision}".encode()


def seal(raw, revision):
    if not 0 < len(raw) <= MAX_IMAGE:
        raise Unavailable()
    cipher, aad = _cipher(revision)
    nonce = secrets.token_bytes(12)
    return base64.b64encode(nonce + cipher.encrypt(nonce, raw, aad)).decode()


def read():
    from cryptography.exceptions import InvalidTag

    try:
        (record,) = query(READ)
        revision = record["revision"]
        if (
            type(revision) is not int
            or revision < 1
            or not isinstance(record["sealed"], str)
            or len(record["sealed"]) > 1_800_000
        ):
            raise Unavailable()
        blob = base64.b64decode(record["sealed"], validate=True)
        cipher, aad = _cipher(revision)
        raw = cipher.decrypt(blob[:12], blob[12:], aad)
        if not 0 < len(raw) <= MAX_IMAGE:
            raise Unavailable()
        return revision, raw
    except (InvalidTag, ValueError, TypeError, KeyError):
        raise Unavailable() from None


def validate(conn):
    tables = {
        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if (
        not TABLES.issubset(tables)
        or conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]
        or conn.execute("SELECT count(*) FROM trust_epoch").fetchone() != (1,)
    ):
        raise Unavailable()


def provision(source):
    """One-time offline import, only with writers paused. Never replaces a row."""
    uri = Path(source).resolve(strict=True).as_uri() + "?mode=ro"
    with (
        closing(sqlite3.connect(uri, uri=True)) as origin,
        closing(sqlite3.connect(":memory:")) as copy,
    ):
        validate(origin)
        # A database in WAL mode must be converted to a standalone image.
        # VACUUM INTO uses a consistent read, including any committed WAL pages.
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmpfile = str(Path(tmp) / "seed.db")
            origin.execute("VACUUM INTO ?", (tmpfile,))
            with closing(sqlite3.connect(tmpfile)) as clean:
                clean.execute("PRAGMA journal_mode=DELETE")
                clean.backup(copy)
        validate(copy)
        raw = copy.serialize()
    if len(raw) > MAX_IMAGE - RESERVE:
        raise Unavailable()
    encrypted = seal(raw, 1)
    query(CREATE)
    if query(SEED, [encrypted]) != [{"revision": 1}] or read() != (1, raw):
        raise Unavailable()


@contextmanager
def connect(path, *, readonly=False, **options):
    """Complete a logical operation before publishing any changed image."""
    if not enabled():
        if readonly:
            path = Path(path).resolve().as_uri() + "?mode=ro"
            options["uri"] = True
        with closing(sqlite3.connect(path, **options)) as local:
            yield local
        return
    revision, raw = read()
    with closing(sqlite3.connect(":memory:", **options)) as db:
        db.deserialize(raw)
        db.execute("PRAGMA trusted_schema=OFF")
        if readonly:
            db.execute("PRAGMA query_only=ON")
        validate(db)
        yield db
        if readonly:
            return
        if db.in_transaction:
            raise Unavailable()
        changed = db.serialize()
        if raw != changed:
            validate(db)
            answer = query(SWAP, [seal(changed, revision + 1), str(revision)])
            if answer != [{"revision": revision + 1}]:
                raise Unavailable()


def check_capacity():
    if enabled():
        with connect(None, readonly=True) as db:
            if len(db.serialize()) > MAX_IMAGE - RESERVE:
                raise Unavailable()
