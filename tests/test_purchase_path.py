"""Public discovery and counters must agree with the actual REST tier."""
import base64
import json
from pathlib import Path
import sqlite3
from unittest.mock import AsyncMock

import main


def test_quick_discovery_and_request(client):
    url = "https://scanpay-ob3w.onrender.com/api/v1/scan/quick"
    route = "/api/v1/scan/quick"
    manifest = client.get("/.well-known/x402").json()
    assert manifest["endpoints"]["quick_scan"] == url
    assert manifest["pricing"]["quick_scan_usdc"] == 0.02
    for doc in [client.get("/bazaar.json").json(),
                json.loads((Path(__file__).resolve().parents[1] / "bazaar.json").read_text())]:
        product = next(p for p in doc["products"] if p["id"] == "quick-scan")
        assert (product["url"], product["method"], product["price_usd"]) == (url, "POST", 0.02)
    assert client.get("/.well-known/agent-card.json").json()["interfaces"]["quick_scan_api"] == url
    assert "scan_quick" in {t["name"] for t in client.get("/.well-known/mcp.json").json()["tools"]}
    for path in ["/", "/SKILL.md", "/PAY.md", "/llms.txt"]:
        page = client.get(path).text
        assert route in page and "0.02 USDC" in page
    op = client.get("/openapi.json").json()["paths"][route]["post"]
    body = op["requestBody"]["content"]["application/json"]
    alias = client.get("/openapi.json").json()["paths"]["/v2/scan/quick"]["post"]
    assert alias["requestBody"] == op["requestBody"]
    assert alias["responses"] == op["responses"]
    assert "PAYMENT-RESPONSE" in op["responses"]["200"]["headers"]
    assert "PAYMENT-REQUIRED" in op["responses"]["402"]["headers"]
    for resp in [client.get(route), client.post(route, json=body["example"])]:
        assert resp.status_code == 402
        quote = json.loads(base64.b64decode(resp.headers["payment-required"]))
        assert quote["resource"]["url"] == url
        assert len(quote["accepts"]) == 2
        assert {a["amount"] for a in quote["accepts"]} == {"20000"}
        assert all(a["asset"] and a["payTo"] for a in quote["accepts"])
    assert client.post(route, json={}).status_code == 422


def test_stats_do_not_count_wallet_or_unmatched_payments(client, monkeypatch):
    monkeypatch.setattr(main, "onchain_revenue", AsyncMock(return_value=1.234))
    main.store_payment("test-a", "sample", 20000, "testnet")
    main.mark_payment_used("test-a")
    main.store_payment("test-b", "sample", 20000, "testnet")
    main.record_scan("test-b", "python", "test", 0, "none")
    first = client.get("/api/v1/stats").json()["telemetry"]
    assert first["merchant_balance_base_usdc"] == 1.234
    assert first["lifetime_revenue_usdc"] is None
    assert first["matched_scan_payments"] == 0
    main.mark_payment_used("test-b")
    main.record_scan("test-b", "python", "test", 0, "none")
    second = client.get("/api/v1/stats").json()["telemetry"]
    assert second["matched_scan_payments"] == 1
    assert second["lifetime_revenue_usdc"] is None


def test_failed_stats_read_is_not_an_empty_store(client, monkeypatch, tmp_path):
    missing = tmp_path / "missing.db"
    monkeypatch.setattr(main, "DB_PATH", str(missing))
    monkeypatch.setattr(main, "onchain_revenue", AsyncMock(return_value=None))
    result = client.get("/api/v1/stats").json()
    assert result["status"] == "degraded"
    assert result["telemetry"]["matched_scan_payments"] is None
    assert result["telemetry"]["settled_x402_payments"] is None
    assert result["telemetry"]["total_scans_processed"] is None
    assert not missing.exists()


def test_stats_do_not_count_expired_credits(client, monkeypatch):
    monkeypatch.setattr(main, "onchain_revenue", AsyncMock(return_value=None))
    from src.session import create_session_voucher
    create_session_voucher(main.DB_PATH, "test_tx", "payer")
    assert client.get("/api/v1/stats").json()["telemetry"]["active_session_vouchers"] == 1
    with sqlite3.connect(main.DB_PATH) as conn:
        conn.execute("UPDATE session_vouchers SET expires_at = 0")
    assert client.get("/api/v1/stats").json()["telemetry"]["active_session_vouchers"] == 0


def test_revision_discloses_only_a_valid_public_commit(client, monkeypatch):
    for value, expected in [("a1" * 20, "a1" * 20), ("unrelated", None), ("z" * 40, None)]:
        monkeypatch.setenv("RENDER_GIT_COMMIT", value)
        assert client.get("/api/v1/health").json()["revision"] == expected


def test_unavailable_engine_stops_checkout_before_spending(testnet_client, monkeypatch):
    from unittest.mock import Mock
    monkeypatch.setattr(main, "JS_AVAILABLE", False)
    settle = AsyncMock(side_effect=AssertionError("unexpected settlement"))
    consume = Mock(side_effect=AssertionError("unexpected voucher consumption"))
    monkeypatch.setattr(main, "settle_x402_facilitator_payload", settle)
    monkeypatch.setattr(main, "consume_session_credit", consume)
    for endpoint in ["/api/v1/scan", "/v2/scan", "/api/v1/scan/quick", "/v2/scan/quick"]:
        for lang in ("javascript", "typescript", "tsx"):
            body = {"language": lang, "source_code": "const a = 1;"}
            for h in ({}, {"PAYMENT-SIGNATURE": "synthetic"}, {"X-SCANPAY-SESSION": "synthetic"}):
                assert testnet_client.post(endpoint, json=body, headers=h).status_code == 503
        assert testnet_client.post(endpoint, json={"source_code": "print(1)"}).status_code == 402
    consume.assert_not_called()
    settle.assert_not_awaited()


def test_offline_quick_receipt_matches_one_delivered_scan(testnet_client, monkeypatch):
    synthetic = {"tx_signature": "test-confirmation", "payer": "test-only", "network": "testnet"}
    settle = AsyncMock(return_value=synthetic)
    monkeypatch.setattr(main, "settle_x402_facilitator_payload", settle)
    monkeypatch.setattr(main, "onchain_revenue", AsyncMock(return_value=None))
    response = testnet_client.post("/api/v1/scan/quick",
                                   json={"source_code": "print(42)", "language": "python"},
                                   headers={"PAYMENT-SIGNATURE": "synthetic"})
    assert response.status_code == 200
    assert response.json()["tier"] == "quick"
    assert response.json()["findings_count"] == 0
    assert json.loads(base64.b64decode(response.headers["PAYMENT-RESPONSE"]))["transaction"] == "test-confirmation"
    settle.assert_awaited_once_with("synthetic", service="quick_scan")
    report = testnet_client.get("/api/v1/stats").json()["telemetry"]
    assert report["total_scans_processed"] == report["matched_scan_payments"] == 1
    assert report["lifetime_revenue_usdc"] is None
