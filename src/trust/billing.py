"""Base USDC x402 exact. Buyers sign. This seller holds no keys."""

import base64
import binascii
import json
import re
import sqlite3
import time

import httpx
from pydantic import ValidationError

from ..discovery import (
    BASE_CAIP2,
    BASE_USDC_CONTRACT,
    CANONICAL_URL,
    MERCHANT_EVM_WALLET,
)
from . import ledger, recovery
from .evidence import EXAMPLE, Batch, evaluate
from .ledger import Stop, digest

ROUTE = "/api/v1/trust/check"
URL = CANONICAL_URL + ROUTE
DESCRIPTION = (
    "Check 1–10 redacted API deliveries against charges, expected fields, "
    "freshness and instruction patterns. Compare providers for the same task. "
    "Caller evidence only. 0.02 USDC per batch on Base."
)
FACILITATOR = "https://facilitator.payai.network"
FEE = 20000
MAX_BODY = 65536


def encode(value):
    return base64.b64encode(json.dumps(value, separators=(",", ":")).encode()).decode()


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate keys")
    return obj


def invalid_number(_):
    raise ValueError("not a JSON number")


def parse(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_number)
    except (ValueError, UnicodeError, RecursionError):
        raise Stop(400, "invalid_json") from None


def requirement():
    return {
        "scheme": "exact",
        "network": BASE_CAIP2,
        "asset": BASE_USDC_CONTRACT,
        "payTo": MERCHANT_EVM_WALLET,
        "amount": str(FEE),
        "maxTimeoutSeconds": 300,
        "extra": {"name": "USD Coin", "version": "2"},
    }


def discovery():
    # Only fixed redacted examples leave the service, never the order being checked.
    request = {
        "type": "object",
        "required": ["order_id", "checks"],
        "additionalProperties": False,
        "properties": {
            "order_id": {"type": "string", "pattern": "^[a-f0-9]{32}$"},
            "checks": {
                "type": "array",
                "minItems": 1,
                "maxItems": 10,
                "items": {"type": "object"},
            },
        },
    }
    return {
        "bazaar": {
            "info": {
                "input": {
                    "type": "http",
                    "method": "POST",
                    "bodyType": "json",
                    "body": EXAMPLE,
                },
                "output": {
                    "type": "json",
                    "example": evaluate(Batch.model_validate(EXAMPLE)),
                },
            },
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["input", "output"],
                "properties": {
                    "input": {
                        "type": "object",
                        "required": ["type", "method", "bodyType", "body"],
                        "additionalProperties": False,
                        "properties": {
                            "type": {"type": "string", "const": "http"},
                            "method": {"type": "string", "enum": ["POST"]},
                            "bodyType": {"type": "string", "enum": ["json"]},
                            "body": request,
                        },
                    },
                    "output": {
                        "type": "object",
                        "required": ["type", "example"],
                        "properties": {
                            "type": {"type": "string"},
                            "example": {"type": "object"},
                        },
                    },
                },
            },
        }
    }


def quote():
    return {
        "x402Version": 2,
        "resource": {
            "url": URL,
            "mimeType": "application/json",
            "description": DESCRIPTION,
        },
        "accepts": [requirement()],
        "extensions": discovery(),
    }


def unpack(proof):
    if not isinstance(proof, str) or len(proof) > 16384:
        raise Stop(400, "invalid_payment")
    try:
        payload = parse(base64.b64decode(proof, validate=True))
        accepted, inner = payload["accepted"], payload["payload"]
        auth, sig = inner["authorization"], inner["signature"]
        payer, nonce = auth["from"].lower(), auth["nonce"].lower()
        if (
            payload["x402Version"] != 2
            or payload["resource"]["url"] != URL
            or not isinstance(accepted, dict)
            or any(accepted.get(k) != v for k, v in requirement().items())
            or set(inner) != {"authorization", "signature"}
            or set(auth)
            != {"from", "to", "value", "validAfter", "validBefore", "nonce"}
            or not re.fullmatch("0x[0-9a-f]{40}", payer)
            or payer in (MERCHANT_EVM_WALLET.lower(), "0x" + "0" * 40)
            or auth["to"].lower() != MERCHANT_EVM_WALLET.lower()
            or auth["value"] != str(FEE)
            or not re.fullmatch("0x[0-9a-fA-F]{130}", sig)
            or not re.fullmatch("0x[0-9a-f]{64}", nonce)
            or any(
                not re.fullmatch("[0-9]{1,12}", auth[k])
                for k in ("validAfter", "validBefore")
            )
        ):
            raise ValueError()
        return (
            {
                "x402Version": 2,
                "accepted": requirement(),
                "resource": quote()["resource"],
                "extensions": discovery(),
                "payload": inner,
            },
            payer,
            nonce,
        )
    except (KeyError, AttributeError, TypeError, ValueError, binascii.Error):
        raise Stop(400, "payment_terms_mismatch") from None


async def exchange(step, payment):
    request = {
        "x402Version": 2,
        "paymentPayload": payment,
        "paymentRequirements": requirement(),
    }
    async with httpx.AsyncClient(timeout=18, follow_redirects=False) as client:
        response = await client.post(FACILITATOR + "/" + step, json=request)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise TypeError("unexpected facilitator response")
        return data


async def process(path, batch, proof, recovery_tx=None):
    payment, payer, nonce = unpack(proof)
    auth = payment["payload"]["authorization"]
    binding = (
        digest([payer, batch.order_id]),
        digest([payer, nonce]),
        digest([batch.model_dump(), payment]),
        len(batch.checks),
    )
    now = int(time.time())
    recovering = recovery_tx is not None
    if recovering:
        recovery_tx = recovery.txid(recovery_tx)
    previous = ledger.reserve(path, now, *binding, insert=False, recovering=recovering)
    result = evaluate(batch)
    if recovering:
        if previous:
            if (
                previous[0]["transaction"] != recovery_tx
                or digest(result) != previous[1]
            ):
                raise Stop(409, "recovery_conflict", next_action=recovery.WAIT)
            return result, {**previous[0], "payer": payer}, True
        await recovery.verify(recovery_tx, auth, FEE)
        receipt = {
            "success": True,
            "transaction": recovery_tx,
            "payer": payer,
            "network": BASE_CAIP2,
        }
        try:
            ledger.finish(path, int(time.time()), binding[0], receipt, result)
        except Stop as error:
            if error.code != 409:
                raise
            prior = ledger.reserve(path, now, *binding, insert=False, recovering=True)
            if (
                not prior
                or prior[0]["transaction"] != recovery_tx
                or prior[1] != digest(result)
            ):
                raise
        return result, receipt, True
    if not previous:
        if not int(auth["validAfter"]) < now < int(auth["validBefore"]) <= now + 305:
            raise Stop(400, "authorization_outside_window")
        checked = await exchange("verify", payment)
        if (
            checked.get("isValid") is not True
            or str(checked.get("payer", "")).lower() != payer
        ):
            raise Stop(400, "payment_not_verified")
        previous = ledger.reserve(path, int(time.time()), *binding, insert=True)
    if previous:
        receipt, expected = previous
        if digest(result) != expected:
            raise Stop(409, "policy_changed_do_not_resign")
        return result, {**receipt, "payer": payer}, True

    # The claim is committed before the single network write. A timeout cannot
    # trigger another settlement or trigger a fallback to another facilitator.
    try:
        paid = await exchange("settle", payment)
        tx = str(paid.get("transaction", "")).lower()
        if (
            paid.get("success") is not True
            or paid.get("network") != BASE_CAIP2
            or str(paid.get("payer", "")).lower() != payer
            or not re.fullmatch(r"0x[0-9a-f]{64}", tx)
            or int(tx, 16) == 0
            or str(paid.get("amount", FEE)) != str(FEE)
        ):
            raise Stop(
                503,
                "settlement_unknown",
                next_action="reconcile_do_not_resign",
                transaction=tx if re.fullmatch(r"0x[0-9a-f]{64}", tx) else None,
            )
        receipt = {
            "success": True,
            "transaction": tx,
            "payer": payer,
            "network": BASE_CAIP2,
        }
        ledger.finish(path, int(time.time()), binding[0], receipt, result)
        return result, receipt, False
    except (httpx.HTTPError, ValueError, TypeError, sqlite3.Error, OSError):
        raise Stop(
            503, "settlement_unknown", next_action="reconcile_do_not_resign"
        ) from None


async def checkout(path, body, proof, enabled, recovery_tx=None):
    if not enabled:
        raise Stop(503, "delivery_check_disabled")
    try:
        if (
            len(json.dumps(body, ensure_ascii=False, allow_nan=False).encode())
            > MAX_BODY
        ):
            raise Stop(413, "batch_too_large")
        batch = Batch.model_validate(body)
    except (ValueError, TypeError, ValidationError, RecursionError):
        raise Stop(422, "invalid_batch")
    if recovery_tx is not None and not proof:
        raise Stop(400, "original_proof_required", next_action=recovery.WAIT)
    if not proof:
        try:
            quota = ledger.status(path, int(time.time()))
        except sqlite3.Error:
            raise Stop(503, "journal_unavailable") from None
        if not quota["available"]:
            raise Stop(429, "admission_limit", retry_after_s=quota["retry_after_s"])
        raise Stop(402, "payment_required", **quote())
    try:
        return await process(path, batch, proof, recovery_tx)
    except (httpx.HTTPError, ValueError, TypeError, sqlite3.Error, OSError):
        raise Stop(
            503, "verification_unavailable", next_action="do_not_resign"
        ) from None
