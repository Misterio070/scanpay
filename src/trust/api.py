"""Transport adapters share a single checkout and one receipt journal."""

import json
import os
import sqlite3
import time

from fastapi import Request
from fastapi.responses import JSONResponse

from ..discovery import MERCHANT_EVM_WALLET
from . import billing, ledger
from .billing import DESCRIPTION, MAX_BODY, ROUTE, URL, encode, quote
from .evidence import EXAMPLE, Batch
from .ledger import Stop

TOOL = "check_delivery"
STATUS = "/api/v1/trust/status"
RECOVERY_HEADER = "X-ScanPay-Recover"
RECOVERY_META = "scanpay/recover"
GUIDE = """
## Delivery Check
POST /api/v1/trust/check or MCP check_delivery. Quote by GET first.
0.02 USDC total for 1–10 observations on Base (8453), exact EIP-3009.
Read /api/v1/trust/status for schema, example, capacity and availability.
Use a fresh random 32-character lowercase hexadecimal order_id per batch.
Send only redacted fields and opaque job labels. Never send credentials.
If a response is lost, repeat the SAME body with the SAME payment proof.
For a lost settlement reply, use POST /api/v1/trust/check/recover. Supply the original proof and the finalized Base
transaction hash in X-ScanPay-Recover or MCP _meta["scanpay/recover"].
Recovery verifies a reserved order only and never initiates settlement.
Never sign again for a pending or unknown result. Results evaluate supplied
evidence only. A verdict never authorizes a payment or verifies external truth.
"""


def enabled(mode, merchant):
    return (
        mode == "mainnet"
        and merchant.lower() == MERCHANT_EVM_WALLET.lower()
        and os.getenv("SCANPAY_TRUST_ENABLED", "1") == "1"
    )


def tool():
    schema = Batch.model_json_schema()
    schema["anyOf"] = [{"maxProperties": 0}, {"required": schema.pop("required")}]
    schema["examples"] = [EXAMPLE]
    return {
        "name": TOOL,
        "description": DESCRIPTION
        + (
            " Send {} for terms only. For a check, include both order_id and checks. "
            "Check readiness before authorizing a purchase."
        ),
        "inputSchema": schema,
    }


def product(active):
    return {
        "id": "delivery-check",
        "name": "Delivery Check",
        "price_usd": 0.02,
        "url": URL,
        "method": "POST",
        "network": "eip155:8453",
        "batch": [1, 10],
        "description": DESCRIPTION,
        "available": active,
    }


def problem(error):
    headers = {"Cache-Control": "no-store"}
    if error.code == 402:
        headers.update(
            {
                "PAYMENT-REQUIRED": encode(quote()),
                "WWW-Authenticate": "x402",
                "Access-Control-Expose-Headers": "PAYMENT-REQUIRED",
            }
        )
    if "retry_after_s" in error.body:
        headers["Retry-After"] = str(error.body["retry_after_s"])
    return JSONResponse(error.body, status_code=error.code, headers=headers)


async def read_body(request, limit=MAX_BODY):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > limit:
            raise Stop(413, "body_too_large")
        raw.extend(chunk)
    return billing.parse(raw) if raw else None


def recovery_hint(request, meta):
    hints = request.headers.getlist(RECOVERY_HEADER)
    if isinstance(meta, dict) and RECOVERY_META in meta:
        hints.append(meta[RECOVERY_META])
    if not hints:
        return None
    if len(hints) != 1 or not isinstance(hints[0], str):
        raise Stop(400, "ambiguous_recovery", next_action="reconcile_do_not_resign")
    return hints[0]


async def via_mcp(request, body, path, active):
    params = body.get("params")
    if not isinstance(params, dict):
        return None
    if body.get("method") != "tools/call" or params.get("name") != TOOL:
        return None
    rid = body.get("id")
    if type(rid) not in (str, int) or body.get("jsonrpc") != "2.0" or "result" in body:
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Expected tools/call request with id",
                },
            },
            status_code=400,
        )
    try:
        meta = params.get("_meta", {})
        payment = meta.get("x402/payment") if isinstance(meta, dict) else None
        proof = request.headers.get("PAYMENT-SIGNATURE")
        if len(request.headers.getlist("PAYMENT-SIGNATURE")) > 1:
            raise Stop(400, "ambiguous_payment")
        if payment is not None:
            if not isinstance(payment, dict) or proof:
                raise Stop(400, "ambiguous_payment")
            proof = encode(payment)
        recovery = recovery_hint(request, meta)
        args = params.get("arguments", {})
        if active and args == {} and proof is None and recovery is None:
            # Successful read-only discovery. A paying client must never auto-retry
            # an empty call as a paid request. Only a valid batch can challenge.
            response = {
                "isError": False,
                "structuredContent": {
                    **quote(),
                    "quote_only": True,
                    "authorize_payment": False,
                    "status_url": URL.removesuffix("/check") + "/status",
                },
            }
        else:
            result, receipt, cached = await billing.checkout(
                path, args, proof, active, recovery
            )
            response = {
                "isError": False,
                "structuredContent": result,
                "_meta": {"x402/payment-response": receipt, "scanpay/replayed": cached},
            }
    except Stop as e:
        response = {"isError": True, "structuredContent": e.body}
    response["content"] = [
        {"type": "text", "text": json.dumps(response["structuredContent"])}
    ]
    return JSONResponse(
        {"jsonrpc": "2.0", "id": rid, "result": response},
        headers={"Cache-Control": "no-store"},
    )


def install(app, path, active):
    @app.get(STATUS)
    async def trust_status():
        """Current-store counters measure facilitator acknowledgments, not external revenue."""
        try:
            quota = ledger.status(path(), int(time.time()), include_activity=True)
        except sqlite3.Error:
            return problem(Stop(503, "journal_unavailable"))
        return JSONResponse(
            {
                "enabled": active(),
                "ready": active() and quota["available"] > 0,
                "capacity": quota,
                "product": product(active()),
                "tool": tool(),
                "example": EXAMPLE,
                "guide": GUIDE,
                "recovery": {
                    "url": URL + "/recover",
                    "tx_header": RECOVERY_HEADER,
                    "mcp_meta": RECOVERY_META,
                    "requires_original_proof": True,
                    "requires_existing_reservation": True,
                    "never_settles": True,
                },
                "storage": {
                    "scope": "current_database",
                    "survives_replacement": "unverified",
                },
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(ROUTE)
    async def trust_quote():
        """Get exact terms for a batch. Check status before signing."""
        if not active():
            return problem(Stop(503, "delivery_check_disabled"))
        return problem(Stop(402, "payment_required", **quote()))

    @app.post(ROUTE + "/recover", include_in_schema=False)
    @app.post(
        ROUTE,
        responses={
            402: {"description": "Base USDC payment required"},
            409: {"description": "Conflict or pending settlement"},
            429: {"description": "Retry after next UTC permit"},
        },
    )
    async def trust_check(request: Request):
        """Check delivery evidence and compare prices. Supply a new order_id once per batch."""
        try:
            body = await read_body(request)
            recovery = recovery_hint(request, {})
            if request.url.path.endswith("/recover") and recovery is None:
                raise Stop(
                    400,
                    "recovery_transaction_required",
                    next_action="reconcile_do_not_resign",
                )
            if (
                body is None
                and not request.headers.get("PAYMENT-SIGNATURE")
                and recovery is None
            ):
                return await trust_quote()
            if len(request.headers.getlist("PAYMENT-SIGNATURE")) > 1:
                raise Stop(400, "ambiguous_payment")
            result, receipt, cached = await billing.checkout(
                path(),
                body,
                request.headers.get("PAYMENT-SIGNATURE"),
                active(),
                recovery,
            )
            return JSONResponse(
                result,
                headers={
                    # Restore a byte-identical receipt even when payer was reattached last.
                    "PAYMENT-RESPONSE": encode(dict(sorted(receipt.items()))),
                    "Cache-Control": "no-store",
                    "X-ScanPay-Replayed": str(cached).lower(),
                    "Access-Control-Expose-Headers": "PAYMENT-RESPONSE, X-ScanPay-Replayed",
                },
            )
        except Stop as e:
            return problem(e)


def document(schema):
    definitions = schema.setdefault("components", {}).setdefault("schemas", {})
    batch = Batch.model_json_schema(ref_template="#/components/schemas/Trust{model}")
    for key, definition in batch.pop("$defs", {}).items():
        definitions["Trust" + key] = definition
    post = schema["paths"][ROUTE]["post"]
    post["summary"] = (
        "Check API responses for stale data, missing fields and overcharges"
    )
    post["description"] = DESCRIPTION + (
        " Return a decision for each job and the cheapest compliant result per task."
        " Use opaque identifiers. Never include private data, credentials or raw payloads."
    )
    post["parameters"] = [
        {
            "in": "header",
            "name": RECOVERY_HEADER,
            "required": False,
            "description": "Only for a lost reply. Include the original proof and a finalized transaction hash. Never sign twice.",
            "schema": {"type": "string", "pattern": "^0x[0-9a-fA-F]{64}$"},
        }
    ]
    post["requestBody"] = {
        "required": True,
        "content": {"application/json": {"example": EXAMPLE, "schema": batch}},
    }
    post["x-upgrade-meta"] = {"protocol": "x402", "version": 2, **billing.requirement()}
    for op in (post, schema["paths"][ROUTE]["get"]):
        op["responses"]["402"] = {
            "description": "Base USDC exact",
            "headers": {"PAYMENT-REQUIRED": {"schema": {"type": "string"}}},
        }
    post["responses"]["503"] = {"description": "Reconcile without a second payment"}
    post["responses"]["200"] = {
        "description": "Job actions, failed checks and best compliant offers",
        "headers": {"PAYMENT-RESPONSE": {"schema": {"type": "string"}}},
        "content": {
            "application/json": {
                "example": billing.discovery()["bazaar"]["info"]["output"]["example"],
                "schema": delivery_output(),
            }
        },
    }


def delivery_output():
    item = {
        "type": "object",
        "required": ["job", "action", "reasons", "failed_rule_indexes", "quarantine"],
        "properties": {
            "job": {"type": "string"},
            "action": {
                "type": "string",
                "enum": [
                    "ACCEPT",
                    "REFRESH",
                    "RECONCILE",
                    "QUARANTINE",
                    "REJECT",
                    "WAIT",
                ],
            },
            "reasons": {"type": "array", "items": {"type": "string"}},
            "failed_rule_indexes": {"type": "array", "items": {"type": "integer"}},
            "quarantine": {"type": "boolean"},
        },
    }
    props = {
        "order_id": {"type": "string", "pattern": "^[a-f0-9]{32}$"},
        "checks": {"type": "array", "minItems": 1, "maxItems": 10, "items": item},
        "counts": {"type": "object", "additionalProperties": {"type": "integer"}},
        "cheapest_compliant_job_by_task": {
            "type": "object",
            "additionalProperties": {"type": "string"},
        },
        "policy": {"type": "string"},
        "scope": {"type": "string", "enum": ["caller_observations_only"]},
        "authorize_payment": {"type": "boolean", "enum": [False]},
    }
    return {"type": "object", "properties": props, "required": list(props)}
