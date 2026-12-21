"""Buyer integration. Supply an existing agent x402 client and a private journal.
No wallet integration, signing key, periodic task or API call at import time.
"""

import base64
import hashlib
import json
import re
import sqlite3
from contextlib import closing

URL = "https://scanpay-ob3w.onrender.com/api/v1/trust/check"
ACTION = {"ACCEPT", "REFRESH", "REJECT", "RECONCILE", "QUARANTINE", "WAIT"}


def fingerprint(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


class DeliveryAgent:
    """An event-driven adapter. Send batches as jobs finish, not on a timer."""

    def __init__(self, database, buyer, budget_micro):
        if type(budget_micro) is not int or budget_micro < 0:
            raise ValueError("nonnegative fixed lifetime budget required")
        self.path = database
        self.buyer = buyer
        self.budget = budget_micro
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS dispatch(
                ticket TEXT PRIMARY KEY, fingerprint TEXT UNIQUE, status TEXT,
                receipt TEXT UNIQUE, answer TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS confirmations(
                ticket TEXT PRIMARY KEY, receipt TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS history(
                source TEXT, task TEXT, action TEXT, count INTEGER,
                PRIMARY KEY (source, task, action))""")

    async def review(self, batch):
        """buyer(url, body, max_micro, network) must pin payee/asset, sign once,
        stop on an ambiguous response and return an httpx-compatible Response.
        """
        if not 1 <= len(batch["checks"]) <= 10:
            raise ValueError("batch size")
        ticket = fingerprint(batch["order_id"])
        key = fingerprint(batch)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT fingerprint,status,answer FROM dispatch WHERE ticket=?",
                (ticket,),
            ).fetchone()
            if prior:
                if prior[0] != key:
                    raise ValueError("order conflict")
                if prior[1] == "complete":
                    return json.loads(prior[2])
                return {"action": "RECONCILE", "authorize_payment": False}
            if (
                db.execute("SELECT count(*) FROM dispatch").fetchone()[0] + 1
            ) * 20000 > self.budget:
                return {"action": "BUDGET_STOP", "authorize_payment": False}
            db.execute(
                "INSERT INTO dispatch VALUES (?,?,'sent',NULL,NULL)", (ticket, key)
            )
        try:
            r = await self.buyer(URL, batch, 20000, "eip155:8453")
            return self._store(batch, r)
        except Exception:  # noqa: BLE001 - never retry a payment after an ambiguous reply
            return {"action": "RECONCILE", "authorize_payment": False}

    async def recover(self, batch, transaction, read_only):
        """Use only the buyer transport's original proof on the recovery-only route.
        read_only(url, body, transaction) must never sign, pay or follow redirects.
        A poll does not consume budget and cannot start a new order.
        """
        if (
            not isinstance(transaction, str)
            or not re.fullmatch(r"0x[0-9a-fA-F]{64}", transaction)
            or not int(transaction, 16)
        ):
            raise ValueError("invalid transaction")
        ticket = fingerprint(batch["order_id"])
        with closing(sqlite3.connect(self.path)) as db:
            prior = db.execute(
                "SELECT fingerprint,status,answer,receipt FROM dispatch WHERE ticket=?",
                (ticket,),
            ).fetchone()
        if not prior or prior[0] != fingerprint(batch):
            raise ValueError("unrecognized order")
        if prior[1] == "complete":
            if prior[3] != fingerprint(transaction.lower()):
                raise ValueError("receipt conflict")
            return json.loads(prior[2])
        try:
            r = await read_only(URL + "/recover", batch, transaction)
            return self._store(batch, r, transaction.lower())
        except Exception:  # noqa: BLE001 - a failed recovery never authorizes another payment
            return {"action": "RECONCILE", "authorize_payment": False}

    def _store(self, batch, r, expected_tx=None):
        ticket = fingerprint(batch["order_id"])
        try:
            if r.status_code != 200:
                return {
                    "action": "RECONCILE",
                    "http_status": r.status_code,
                    "authorize_payment": False,
                }
            paid = json.loads(
                base64.b64decode(r.headers["PAYMENT-RESPONSE"], validate=True)
            )
            result = r.json()
            jobs = batch["checks"]
            if (
                paid["success"] is not True
                or paid["network"] != "eip155:8453"
                or not re.fullmatch(r"0x[0-9a-fA-F]{64}", paid["transaction"])
                or not int(paid["transaction"], 16)
                or (
                    expected_tx is not None
                    and paid["transaction"].lower() != expected_tx
                )
                or result.get("scope") != "caller_observations_only"
                or result["order_id"] != batch["order_id"]
                or result["authorize_payment"] is not False
                or [x["job"] for x in result["checks"]] != [o["job"] for o in jobs]
                or any(x["action"] not in ACTION for x in result["checks"])
            ):
                raise ValueError("incomplete receipt")
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                changed = db.execute(
                    "UPDATE dispatch SET status='complete',receipt=?,answer=? WHERE ticket=? AND status='sent' AND fingerprint=?",
                    (
                        fingerprint(paid["transaction"].lower()),
                        json.dumps(result),
                        ticket,
                        fingerprint(batch),
                    ),
                )
                if changed.rowcount != 1:
                    raise ValueError("order is no longer pending")
                db.execute(
                    "INSERT INTO confirmations VALUES (?,?)", (ticket, json.dumps(paid))
                )
                for job, check in zip(jobs, result["checks"]):
                    db.execute(
                        """INSERT INTO history VALUES (?,?,?,1)
                        ON CONFLICT(source,task,action) DO UPDATE SET count=count+1""",
                        (job["provider"], job["task"], check["action"]),
                    )
            return result
        except Exception:  # noqa: BLE001 - customer transports may use custom exceptions
            # Never infer a failed charge from a transport or parsing error.
            return {"action": "RECONCILE", "authorize_payment": False}

    def receipt(self, order_id):
        with closing(sqlite3.connect(self.path)) as db:
            saved = db.execute(
                "SELECT receipt FROM confirmations WHERE ticket=?",
                (fingerprint(order_id),),
            ).fetchone()
            return json.loads(saved[0]) if saved else None

    def health(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [
                {"provider": p, "task": t, "observed": n, "accepted": a}
                for p, t, n, a in db.execute("""SELECT source,task,sum(count),
                         sum(CASE WHEN action='ACCEPT' THEN count ELSE 0 END)
                         FROM history GROUP BY source,task ORDER BY source,task""")
            ]
