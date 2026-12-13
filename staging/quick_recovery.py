"""Offline Quick Screen recovery prototype. No API, verification or payment calls.

Use one independent psycopg connection per worker. The caller owns transactions
and must commit stage() before settlement. This module can recover an aggregate
summary only. It cannot reconstruct a full report or a payment response.
"""
import hashlib
import hmac
import json
from dataclasses import dataclass, field

SCHEMA = """
CREATE TABLE IF NOT EXISTS scanpay_stage_quick_v1 (
    intent_hash TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    owner_hash TEXT NOT NULL,
    summary TEXT,
    expires_at BIGINT NOT NULL,
    receipt_hash TEXT UNIQUE,
    CHECK (summary IS NULL OR length(summary) <= 1024)
)
"""


@dataclass(frozen=True)
class Binding:
    # A server-generated random intent, a canonical request digest, a random
    # client-held recovery secret. None of these should be logged.
    intent: bytes = field(repr=False)
    request_digest: bytes = field(repr=False)
    recovery_secret: bytes = field(repr=False)


def _fixed(value):
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("expected 32 bytes")
    return value


def _time(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError("invalid timestamp")
    return value


class Store:
    def __init__(self, connection, key):
        self.db = connection
        self._key = _fixed(key)

    def _digest(self, label, data):
        return hmac.new(self._key, label + b"\0" + _fixed(data), hashlib.sha256).hexdigest()

    def _binding(self, binding):
        return (self._digest(b"intent", binding.intent),
                self._digest(b"request", binding.request_digest),
                self._digest(b"owner", binding.recovery_secret))

    def stage(self, binding, *, findings, risk_score, now, expires_at):
        if not 0 < _time(expires_at) - _time(now) <= 86400:
            raise ValueError("invalid recovery window")
        if type(findings) is not int or not 0 <= findings <= 1_000_000:
            raise ValueError("invalid count")
        if type(risk_score) is not int or not 0 <= risk_score <= 100:
            raise ValueError("invalid score")
        summary = json.dumps({"findings": findings, "risk_score": risk_score})
        row = self.db.execute(
            "INSERT INTO scanpay_stage_quick_v1 "
            "(intent_hash,request_hash,owner_hash,summary,expires_at) "
            "VALUES (%s,%s,%s,%s,%s) ON CONFLICT (intent_hash) DO NOTHING RETURNING 1",
            (*self._binding(binding), summary, expires_at)).fetchone()
        return row is not None

    def confirm_verified(self, binding, *, receipt_digest, now):
        """Trusted internal input only, after verification against this order.

        The verifier supplies a canonical chain-qualified transfer digest.
        A cross-order collision raises a unique violation. Roll back and stop.
        """
        receipt = self._digest(b"receipt", receipt_digest)
        row = self.db.execute(
            "UPDATE scanpay_stage_quick_v1 SET receipt_hash=%s "
            "WHERE intent_hash=%s AND request_hash=%s AND owner_hash=%s "
            "AND expires_at>%s AND summary IS NOT NULL "
            "AND (receipt_hash IS NULL OR receipt_hash=%s) RETURNING 1",
            (receipt, *self._binding(binding), _time(now), receipt)).fetchone()
        return row is not None

    def recover(self, binding, *, now):
        row = self.db.execute(
            "SELECT summary FROM scanpay_stage_quick_v1 "
            "WHERE intent_hash=%s AND request_hash=%s AND owner_hash=%s "
            "AND expires_at>%s AND receipt_hash IS NOT NULL AND summary IS NOT NULL",
            (*self._binding(binding), _time(now))).fetchone()
        return json.loads(row[0]) if row else None

    def purge(self, *, now):
        self.db.execute(
            "UPDATE scanpay_stage_quick_v1 SET summary=NULL "
            "WHERE expires_at<=%s AND summary IS NOT NULL", (_time(now),))
