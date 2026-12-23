"""Offline buyer-entry tests. No real transaction proofs or network."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

import main
from src import mcp_remote

CASES = {
    "scan_code": (
        "scan",
        100000,
        "/api/v1/scan",
        {"source_code": "def add(a,b): return a+b", "language": "python"},
    ),
    "scan_quick": (
        "quick_scan",
        20000,
        "/api/v1/scan/quick",
        {"source_code": "def add(a,b): return a+b", "language": "python"},
    ),
    "simulate_tx": ("preflight", 50000, "/api/v1/preflight/simulate", {}),
    "audit_token": ("token", 50000, "/api/v1/token/audit", {}),
    "scrape_url": ("scrape", 20000, "/api/v1/oracle/scrape", {}),
    "create_session_deposit": ("session", 850000, "/api/v1/session/deposit", {}),
}


def rpc(tool, args):
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


class TestMcpRoute(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stack = __import__("contextlib").ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(main, "PAYMENT_MODE", "mainnet"))
        self.stack.enter_context(
            patch.object(main, "DB_PATH", str(Path(self.tmp.name) / "paper.db"))
        )
        main.init_db()
        self.stack.enter_context(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("network prohibited"),
            )
        )
        self.stack.enter_context(
            patch.object(mcp_remote, "build_diagnostic_preview", return_value={})
        )
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main.app), base_url="http://local.test"
        )
        self.addAsyncCleanup(self.client.aclose)

    async def test_all_six_routes_exact_requirements_no_fulfillment_after_rejection(
        self,
    ):
        for tool, (expected_service, amount, path, args) in CASES.items():
            with self.subTest(tool=tool):
                seen = []

                async def reject(proof, service, seen=seen):
                    req = main.build_x402_requirements(service)["accepts"][0]
                    seen.append((service, int(req["amount"]), req["resource"]))
                    raise ValueError("synthetic rejection")

                args = {
                    **args,
                    (
                        "deposit_tx"
                        if tool == "create_session_deposit"
                        else "payment_tx"
                    ): "OFFLINE_FIXTURE",
                }
                with patch.object(
                    main, "settle_x402_facilitator_payload", side_effect=reject
                ):
                    ans = (await self.client.post("/mcp", json=rpc(tool, args))).json()
                self.assertEqual(len(seen), 1)
                self.assertEqual(seen[0][:2], (expected_service, amount))
                self.assertTrue(seen[0][2].endswith(path))
                self.assertEqual(ans["error"]["code"], -40200)

    async def test_wrong_amount_or_unknown_service_rejected_before_gateway(self):
        with patch.object(main, "settle_x402_facilitator_payload") as gateway:
            for tool, lamports, amount in [
                ("scan_quick", 150000, 100000),
                ("unknown", 150000, 20000),
            ]:
                with self.assertRaises(ValueError):
                    await main.verify_mcp_payment(
                        "OFFLINE_FIXTURE", lamports, amount, tool
                    )
            gateway.assert_not_called()

    async def test_missing_deposit_verifier_fails_closed(self):
        ans = await mcp_remote.handle_mcp_jsonrpc(
            rpc("create_session_deposit", {"deposit_tx": "OFFLINE_FIXTURE"}),
            "fixture",
            "mainnet",
            main.DB_PATH,
        )
        self.assertEqual(ans["error"]["code"], -40200)

    async def test_deposit_voucher_binds_verified_receipt_not_payload(self):
        # Synthetic opaque marker only; no real tx/signature.
        async def settle(proof, service):
            self.assertEqual(service, "session")
            return {
                "tx_signature": "synthetic-receipt",
                "payer": "fixture",
                "amount_lamports": 850000,
                "network": "base",
            }

        with patch.object(main, "settle_x402_facilitator_payload", side_effect=settle):
            ans = (
                await self.client.post(
                    "/mcp",
                    json=rpc(
                        "create_session_deposit", {"deposit_tx": "OFFLINE_FIXTURE"}
                    ),
                )
            ).json()
        self.assertEqual(ans["result"]["session"]["deposit_tx"], "synthetic-receipt")
        self.assertEqual(ans["result"]["session"]["remaining_credits"], 10)
