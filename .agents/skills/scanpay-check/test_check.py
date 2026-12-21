"""Offline fixtures for the local Antigravity check."""

import base64
import json
import runpy
import unittest
from pathlib import Path

app = runpy.run_path(str(Path(__file__).with_name("check.py")))


class PublicCheck(unittest.TestCase):
    def test_cases(self):
        url = app["HOST"] + app["PATH"]
        for case, want in (
            ("good", "READY"),
            ("wrong", "CHECK_FAILED"),
            ("unpaid", "CHECK_FAILED"),
            ("busy", "WAIT"),
            ("offline", "UNKNOWN"),
        ):
            with self.subTest(case=case):
                price = {"mode": "fixed", "currency": "USD", "amount": "0.02"}
                offer = {
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "amount": "20000" if case != "wrong" else "20001",
                    "asset": app["ASSET"],
                    "payTo": app["PAYEE"],
                }
                terms = {"accepts": [offer], "resource": {"url": url}, "x402Version": 2}
                ready = case != "busy"

                def simulate(
                    path, payload=None, case=case, terms=terms, ready=ready, price=price
                ):
                    if case == "offline":
                        raise TimeoutError()
                    if path == app["PATH"]:
                        return 402, terms, base64.b64encode(json.dumps(terms).encode())
                    if path.endswith("/recover"):
                        return (
                            400,
                            {
                                "error": "recovery_transaction_required",
                                "authorize_payment": False,
                            },
                            None,
                        )
                    if path.endswith("/health"):
                        return (
                            200,
                            {
                                "status": "ok",
                                "payment_mode": "mainnet",
                                "revision": "a" * 40,
                            },
                            None,
                        )
                    if path.endswith("/status"):
                        return (
                            200,
                            {
                                "enabled": True,
                                "ready": ready,
                                "example": {},
                                "recovery": {"never_settles": True},
                                "capacity": {
                                    "available": int(ready),
                                    "pending_today": 0,
                                    "completed_today": 0,
                                    "scope": "current_database_utc",
                                },
                            },
                            None,
                        )
                    if path.endswith("/x402"):
                        return 200, {"resources": [url]}, None
                    if path == "/openapi.json":
                        return (
                            200,
                            {
                                "paths": {
                                    app["PATH"]: {
                                        "post": {"x-payment-info": {"price": price}}
                                    }
                                }
                            },
                            None,
                        )
                    self.assertEqual(path, "/mcp")
                    if payload["method"] == "tools/list":
                        return (
                            200,
                            {"result": {"tools": [{"name": "check_delivery"}]}},
                            None,
                        )
                    result = {
                        "isError": case != "unpaid",
                        "structuredContent": terms
                        if ready
                        else {"error": "admission_limit"},
                    }
                    return 200, {"result": result}, None

                for _ in range(2):
                    result = app["run"](simulate)
                    self.assertEqual(result["state"], want)
                    self.assertIsNone(result["external_income"])


if __name__ == "__main__":
    unittest.main()
