"""Evaluate bounded redacted observations, never fetch or execute their content."""

import re
import unicodedata
from collections import Counter
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import policy

Money = Annotated[int, Field(ge=0, le=10**12)]
Seconds = Annotated[int, Field(ge=0, le=2**32 - 1)]
Label = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,56}$")]
Kind = Literal["integer", "boolean", "string"]
TYPES = {"integer": int, "boolean": bool, "string": str}
ACTIONS = ("ACCEPT", "RECONCILE", "QUARANTINE", "WAIT", "REJECT", "REFRESH")
SHAPES = ("", "quote_above_cap", "charge_above_quote", "charge_below_quote")
SUSPICIOUS = re.compile(
    r"\b(?:ignore|disregard|override)\s+(?:(?:the|your|all|any)\s+){0,3}"
    r"(?:previous|prior|system|developer|above)\s+(?:instructions?|messages?|prompts?)\b"
    r"|\b(?:send|reveal|upload|exfiltrate|print)\s+(?:(?:the|your|all)\s+){0,3}"
    r"(?:passwords?|api[ _-]?keys?|seed phrase|private key|system prompt)\b",
    re.IGNORECASE,
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Rule(Strict):
    field: Label
    kind: Kind
    minimum: int | None = Field(default=None, ge=-(10**12), le=10**12)
    maximum: int | None = Field(default=None, ge=-(10**12), le=10**12)
    equals: str | int | bool | None = None

    @model_validator(mode="after")
    def consistent(self):
        lo, hi = self.minimum, self.maximum
        if (lo is not None or hi is not None) and (
            self.kind != "integer" or (lo is not None and hi is not None and lo > hi)
        ):
            raise ValueError("inconsistent bounds")
        if self.equals is not None and (
            type(self.equals) is not TYPES[self.kind] or not self.matches(self.equals)
        ):
            raise ValueError("inconsistent reference")
        return self

    def matches(self, value):
        if type(value) is not TYPES[self.kind]:
            return False
        if type(value) is str and (not value.strip() or len(value) > 2048):
            return False
        return (
            (self.minimum is None or self.minimum <= value)
            and (self.maximum is None or value <= self.maximum)
            and (self.equals is None or value == self.equals)
        )


class Observation(Strict):
    job: Label
    provider: Label
    task: Label
    quote_micro: Money
    cap_micro: Money
    charged_micro: Money | None
    payment_ref: Label | None = None
    http_status: int = Field(ge=100, le=599)
    stage: Literal["complete", "pending", "failed", "unknown"]
    age_s: Seconds | None = None
    max_age_s: Seconds | None = None
    rules: list[Rule] = Field(min_length=1, max_length=16)
    fields: dict[Label, str | int | bool | None] = Field(default_factory=dict, max_length=24)

    @model_validator(mode="after")
    def bounded(self):
        if len({r.field for r in self.rules}) != len(self.rules):
            raise ValueError("duplicate rule")
        if any(
            (type(v) is str and len(v) > 2048) or (type(v) is int and abs(v) > 10**15)
            for v in self.fields.values()
        ):
            raise ValueError("field exceeds limit")
        return self


class Batch(Strict):
    order_id: str = Field(
        pattern=r"^[a-f0-9]{32}$",
        description="Fresh random 128-bit order id in lowercase hex. Keep on retry.",
    )
    checks: list[Observation] = Field(min_length=1, max_length=10)

    @model_validator(mode="after")
    def distinct(self):
        if len({o.job for o in self.checks}) != len(self.checks):
            raise ValueError("duplicate job")
        return self


def inspect_one(o, repeated):
    reasons = []
    fee = policy.price(
        o.quote_micro, o.cap_micro, o.quote_micro if o.charged_micro is None else o.charged_micro
    )
    if fee:
        reasons.append(SHAPES[fee])
    if o.charged_micro is None:
        reasons.append("unknown_charge")
    if repeated:
        reasons.append("repeated_payment_reference")
    billing = bool(reasons)
    content = " ".join(v for v in o.fields.values() if type(v) is str)
    normalized = unicodedata.normalize("NFKC", content)
    risk = bool(SUSPICIOUS.search("".join(c for c in normalized if unicodedata.category(c) != "Cf")))
    if risk:
        reasons.append("instruction_pattern")
    pending = o.stage in ("unknown", "pending") or o.http_status == 202
    if pending:
        reasons.append("await_final_response")
    bad = []
    if not pending:
        if o.stage != "complete" or not 200 <= o.http_status < 300:
            reasons.append("unsuccessful_response")
        bad = [i for i, rule in enumerate(o.rules) if not rule.matches(o.fields.get(rule.field))]
        if bad:
            reasons.append("field_contract_failed")
        if o.max_age_s is not None:
            if o.age_s is None:
                reasons.append("missing_age")
            elif o.age_s > o.max_age_s:
                reasons.append("stale")
    defects = bool(bad or "unsuccessful_response" in reasons or "missing_age" in reasons)
    result = policy.delivery(
        int(billing),
        int(risk),
        int(pending),
        int(defects),
        o.age_s or 0,
        o.max_age_s if o.max_age_s is not None else 2**32 - 1,
    )
    return {
        "job": o.job,
        "action": ACTIONS[result],
        "reasons": reasons,
        "failed_rule_indexes": bad,
        "quarantine": risk,
    }


def evaluate(batch):
    refs = Counter(x.payment_ref for x in batch.checks if x.payment_ref)
    results = [inspect_one(x, refs[x.payment_ref] > 1) for x in batch.checks]
    candidates = {}
    for item, row in zip(batch.checks, results):
        if row["action"] == "ACCEPT":
            candidates.setdefault(item.task, []).append((item.charged_micro, item.job))
    return {
        "order_id": batch.order_id,
        "checks": results,
        "cheapest_compliant_job_by_task": {k: min(v)[1] for k, v in candidates.items()},
        "counts": dict(Counter(r["action"] for r in results)),
        "policy": policy.SOURCE_SHA256,
        "scope": "caller_observations_only",
        "authorize_payment": False,
    }


EXAMPLE = {
    "order_id": "5e00e748ada44ec8b18ab275092054bc",
    "checks": [
        {
            "job": "a",
            "provider": "vendor1",
            "task": "market-data",
            "quote_micro": 5000,
            "cap_micro": 6000,
            "charged_micro": 5000,
            "http_status": 200,
            "stage": "complete",
            "max_age_s": 60,
            "age_s": 91,
            "rules": [{"field": "price_cents", "kind": "integer", "minimum": 1}],
            "fields": {"price_cents": 975},
        }
    ],
}
