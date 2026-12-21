"""ScanPay public status and quote checks. No payment transport, credentials or input."""

import base64
import json
import re
import sys
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

HOST = "https://scanpay-ob3w.onrender.com"
PATH = "/api/v1/trust/check"
PAYEE = "0xb295E606F38C363b476FC546c27226B5fBcAAEFA"
ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(path, payload=None):
    req = Request(
        HOST + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={
            "Content-Type": "application/json",
            "Cache-Control": "no-cache",
            "Accept": "application/json",
        },
    )
    try:
        response = build_opener(NoRedirect).open(req, timeout=45)
    except HTTPError as error:
        response = error
    with response:
        return (
            response.code,
            json.loads(response.read(1024 * 1024)),
            response.headers.get("Payment-Required"),
        )


def run(fetch=request):
    out = {
        "utc": datetime.now(timezone.utc).isoformat(),
        "state": "UNKNOWN",
        "external_income": None,
    }

    def require(ok):
        if not ok:
            raise ValueError("unexpected public contract")

    try:
        out["stage"] = "health"
        code, h, _ = fetch("/api/v1/health")
        require(code == 200 and h["status"] == "ok" and h["payment_mode"] == "mainnet")
        require(re.fullmatch("[a-f0-9]{40}", h["revision"]))
        out["revision"] = h["revision"][:10]
        out["stage"] = "price"
        code, quote, header = fetch(PATH)
        require(
            code == 402
            and quote["resource"]["url"] == HOST + PATH
            and quote["x402Version"] == 2
        )
        terms = quote["accepts"]
        wire = json.loads(base64.b64decode(header, validate=True))
        require(
            wire["accepts"] == terms
            and wire["resource"]["url"] == HOST + PATH
            and len(terms) == 1
        )
        offer = terms[0]
        require(
            offer["network"] == "eip155:8453"
            and offer["scheme"] == "exact"
            and offer["amount"] == "20000"
        )
        require(
            offer["payTo"].lower() == PAYEE.lower()
            and offer["asset"].lower() == ASSET.lower()
        )
        out["stage"] = "discovery"
        code, manifest, _ = fetch("/.well-known/x402")
        require(code == 200 and HOST + PATH in manifest["resources"])
        code, doc, _ = fetch("/openapi.json")
        require(
            code == 200
            and doc["paths"][PATH]["post"]["x-payment-info"]["price"]
            == {"mode": "fixed", "amount": "0.02", "currency": "USD"}
        )
        out["stage"] = "capacity"
        code, live, _ = fetch("/api/v1/trust/status")
        require(
            code == 200
            and live["enabled"] is True
            and live["recovery"]["never_settles"] is True
        )
        cap = live["capacity"]
        require(cap["scope"] == "current_database_utc")
        for key in ("available", "pending_today", "completed_today"):
            require(type(cap[key]) is int and 0 <= cap[key] <= 100)
        require(
            sum(cap[key] for key in ("available", "pending_today", "completed_today"))
            <= 100
        )
        require(live["ready"] is (cap["available"] > 0))
        out.update(
            pending_today_current_store=cap["pending_today"], ready=live["ready"]
        )
        out["stage"] = "recovery_guard"
        code, result, _ = fetch(PATH + "/recover", {})
        require(
            code == 400
            and result["error"] == "recovery_transaction_required"
            and result["authorize_payment"] is False
        )
        out["stage"] = "mcp"
        code, listed, _ = fetch(
            "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        )
        require(
            code == 200
            and sum(t["name"] == "check_delivery" for t in listed["result"]["tools"])
            == 1
        )
        code, r, _ = fetch(
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "check_delivery", "arguments": live["example"]},
            },
        )
        require(code == 200 and r["result"]["isError"] is True)
        challenge = r["result"]["structuredContent"]
        require("checks" not in challenge)
        if live["ready"]:
            require(challenge["accepts"] == terms)
            out["state"] = "READY"
            out["price_agreement"] = True
        else:
            require(challenge["error"] == "admission_limit")
            out["state"] = "WAIT"
            out["price_agreement"] = None
        out["stage"] = "complete"
    except OSError:
        pass
    except (
        TypeError,
        IndexError,
        AttributeError,
        KeyError,
        ValueError,
        RecursionError,
    ):
        out["state"] = "CHECK_FAILED"
    return out


if __name__ == "__main__":
    report = run()
    print(json.dumps(report))
    sys.exit(0 if report["state"] in ("READY", "WAIT") else 1)
