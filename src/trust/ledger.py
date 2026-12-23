"""Single-instance admission and receipt journal, sharing ScanPay's SQLite file."""

import hashlib
import json
import sqlite3
from contextlib import contextmanager

from .. import journal
from .policy import admit

DAY = 86400
SLOT = DAY // 100


def digest(obj):
    return hashlib.sha256(
        json.dumps(
            obj,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


class Stop(Exception):
    def __init__(self, code, reason, **details):
        self.code = code
        self.body = {"error": reason, "authorize_payment": False, **details}


@contextmanager
def db(path):
    with journal.connect(path, timeout=2) as con, con:
        con.execute("BEGIN IMMEDIATE")
        yield con


def init(path, now):
    with db(path) as con:
        con.execute("""CREATE TABLE IF NOT EXISTS trust_epoch(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), born INTEGER NOT NULL)""")
        con.execute("INSERT OR IGNORE INTO trust_epoch VALUES (1, ?)", (now,))
        con.execute("""CREATE TABLE IF NOT EXISTS trust_orders(
            oid TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, fingerprint TEXT NOT NULL,
            created INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','complete')),
            receipt TEXT UNIQUE, report_digest TEXT, size INTEGER NOT NULL)""")
        con.execute("CREATE INDEX IF NOT EXISTS trust_date ON trust_orders(created)")


def capacity(con, now):
    start = now // DAY * DAY
    born = con.execute("SELECT born FROM trust_epoch").fetchone()[0]
    # A lost local file must not reissue today's old slots. On a fresh store,
    # earn one permit at each FUTURE UTC tick. A surviving DB can earn its full
    # allocation from the next day. Deploy one active instance per merchant.
    allowance = max(0, now // SLOT - max(start // SLOT - 1, born // SLOT))
    pending, complete = con.execute(
        """SELECT count(*) FILTER(WHERE state='pending'), count(*) FILTER(WHERE state='complete')
           FROM trust_orders WHERE created >= ? AND created < ?""",
        (start, start + DAY),
    ).fetchone()
    return {
        "pending_today": pending,
        "completed_today": complete,
        "available": max(0, allowance - pending - complete),
        "retry_after_s": SLOT - now % SLOT,
        "store_since": born,
        "scope": "current_database_utc",
        "external_income_micro": None,
    }


def activity(con, now):
    observed, returning = con.execute(
        """SELECT COUNT(*), COALESCE(SUM(n > 1),0) FROM (
            SELECT p.payer, COUNT(*) AS n FROM trust_orders o
            JOIN payments p ON p.tx_signature=json_extract(o.receipt,'$.transaction')
            WHERE o.state='complete' AND p.used=1 AND o.created>=? AND o.created<=?
            GROUP BY p.payer)""",
        (now - 14 * DAY, now),
    ).fetchone()
    return {
        "observed_payers_14d": observed,
        "repeat_payers_14d": returning,
        "buyer_attribution": "unverified_includes_possible_self_tests",
    }


def status(path, now, *, include_activity=False):
    with db(path) as con:
        quota = capacity(con, now)
        if include_activity:
            try:
                quota.update(activity(con, now))
            except sqlite3.Error:
                quota.update(
                    observed_payers_14d=None,
                    repeat_payers_14d=None,
                    buyer_attribution="unavailable",
                )
        return quota


def reserve(path, now, oid, nonce, fingerprint, size, *, insert, recovering=False):
    with db(path) as con:
        rows = con.execute(
            """SELECT oid, nonce, fingerprint, state, receipt, report_digest
                               FROM trust_orders WHERE oid=? OR nonce=?""",
            (oid, nonce),
        ).fetchall()
        if rows:
            if len(rows) != 1 or rows[0][:3] != (oid, nonce, fingerprint):
                raise Stop(409, "binding_conflict")
            if rows[0][3] != "complete":
                if recovering:
                    return None
                raise Stop(
                    409, "settlement_unknown", next_action="reconcile_do_not_resign"
                )
            return json.loads(rows[0][4]), rows[0][5]
        if recovering:
            raise Stop(
                409, "no_original_reservation", next_action="reconcile_do_not_resign"
            )
        quota = capacity(con, now)
        if not admit(size, 100 - quota["available"]):
            raise Stop(429, "admission_limit", retry_after_s=quota["retry_after_s"])
        if insert:
            con.execute(
                """INSERT INTO trust_orders(oid,nonce,fingerprint,created,state,size)
                           VALUES (?,?,?,?,'pending',?)""",
                (oid, nonce, fingerprint, now, size),
            )
        return None


def finish(path, now, oid, receipt, result):
    with db(path) as con:
        tx = receipt["transaction"]
        if con.execute(
            "SELECT 1 FROM payments WHERE tx_signature=? COLLATE NOCASE", (tx,)
        ).fetchone():
            raise Stop(409, "transaction_already_recorded")
        # Prevent reusing the same transaction in the legacy ScanPay routes.
        con.execute(
            """INSERT INTO payments(tx_signature,payer,amount_lamports,network,created_at,used)
                       VALUES (?,?,20000,'base',?,1)""",
            (tx, digest(receipt["payer"]), now),
        )
        saved = con.execute(
            """UPDATE trust_orders SET state='complete',receipt=?,report_digest=?
                            WHERE oid=? AND state='pending'""",
            (
                json.dumps({k: v for k, v in receipt.items() if k != "payer"}),
                digest(result),
                oid,
            ),
        )
        if saved.rowcount != 1:
            raise Stop(409, "reservation_lost")
