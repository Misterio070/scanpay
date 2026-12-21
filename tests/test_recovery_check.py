"""No sent transactions. Exercise a simulated Base node, facilitator and restart."""

import sqlite3
from unittest.mock import AsyncMock

import httpx
import pytest

from src.trust import api, billing, ledger, recovery
from tests.test_delivery_check import PATH, PAYER, TX, batch, buy, payment, verified

pytest_plugins = ["tests.test_delivery_check"]


def historical(signed):
    auth = signed["payload"]["authorization"]
    block = {
        "hash": "0x" + "d" * 64,
        "timestamp": hex(int(auth["validAfter"]) + 1),
        "transactions": [TX],
        "number": "0x99",
    }
    log = {
        "address": recovery.BASE_USDC_CONTRACT,
        "blockHash": block["hash"],
        "blockNumber": block["number"],
        "transactionHash": TX,
        "removed": False,
    }
    payer = recovery.indexed(PAYER)
    receipt = {
        "transactionHash": TX,
        "status": "0x1",
        "blockNumber": block["number"],
        "blockHash": block["hash"],
        "logs": [
            dict(
                log,
                topics=[recovery.USED, payer, auth["nonce"]],
                data="0x",
                logIndex="0x4",
            ),
            dict(
                log,
                topics=[recovery.TRANSFER, payer, recovery.indexed(auth["to"])],
                data="0x" + format(20000, "064x"),
                logIndex="0x5",
            ),
        ],
    }
    return receipt, block, {"number": "0x99"}, auth


def pending(shop):
    c, x = shop
    signed = payment()
    x.side_effect = [verified(), httpx.ReadTimeout("lost reply")]
    assert buy(c, batch(), signed).status_code == 503
    return signed


def restore(c, signed, tx=TX, body=None):
    return c.post(
        PATH + "/recover",
        json=body or batch(),
        headers={"PAYMENT-SIGNATURE": billing.encode(signed), api.RECOVERY_HEADER: tx},
    )


def test_recovery_and_readonly_replay(shop, monkeypatch, tmp_db):
    c, x = shop
    signed = pending(shop)
    rec, block, final, _ = historical(signed)
    calls = []

    async def node(self, url, *, json):
        calls.append(json["method"])
        assert "signature" not in str(json) and "order_id" not in str(json)
        result = ["0x2105", rec, final, block][len(calls) - 1]
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": 1, "result": result},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx.AsyncClient, "post", node)
    first = restore(c, signed)
    assert first.status_code == 200 and first.headers["X-ScanPay-Replayed"] == "true"
    assert restore(c, signed).json() == first.json() == buy(c, batch(), signed).json()
    assert restore(c, signed, tx="0x" + "7" * 64).status_code == 409
    assert x.await_count == 2
    assert calls == [
        "eth_chainId",
        "eth_getTransactionReceipt",
        "eth_getBlockByNumber",
        "eth_getBlockByNumber",
    ]
    with sqlite3.connect(tmp_db) as d:
        assert d.execute("select count(*) from payments").fetchone() == (1,)
    capacity = c.get(api.STATUS).json()["capacity"]
    assert capacity["observed_payers_14d"] == 1 and capacity["repeat_payers_14d"] == 0
    assert (
        capacity["completed_today"] == 1
        and capacity["pending_today"] == 0
        and capacity["external_income_micro"] is None
    )


def test_missing_history_and_missing_hint_do_not_buy(shop, monkeypatch):
    c, x = shop
    verify = AsyncMock()
    monkeypatch.setattr(recovery, "verify", verify)
    signed = payment()
    assert restore(c, signed).status_code == 409
    assert restore(c, signed, "0xwrong").status_code == 400
    assert (
        c.post(
            PATH + "/recover",
            json=batch(),
            headers={"PAYMENT-SIGNATURE": billing.encode(signed)},
        ).status_code
        == 400
    )
    assert (
        c.post(
            PATH + "/recover", json=batch(), headers={api.RECOVERY_HEADER: TX}
        ).status_code
        == 400
    )
    verify.assert_not_awaited()
    x.assert_not_awaited()


def test_recovery_does_not_replace_original_claim(shop, monkeypatch):
    c, x = shop
    s = pending(shop)
    verify = AsyncMock(side_effect=ledger.Stop(503, "receipt_provider_unavailable"))
    monkeypatch.setattr(recovery, "verify", verify)
    assert restore(c, s, body=batch(age_s=2)).status_code == 409
    verify.assert_not_awaited()
    assert restore(c, s).status_code == 503
    assert buy(c, batch(), s).status_code == 409
    assert (
        x.await_count == 2
        and c.get(api.STATUS).json()["capacity"]["pending_today"] == 1
    )


def test_mcp_recovery_round_trip(shop, monkeypatch):
    c, x = shop
    s = pending(shop)
    verify = AsyncMock()
    monkeypatch.setattr(recovery, "verify", verify)
    params = {
        "name": api.TOOL,
        "arguments": batch(),
        "_meta": {"x402/payment": s, api.RECOVERY_META: TX},
    }
    envelope = {"jsonrpc": "2.0", "method": "tools/call", "id": 9, "params": params}
    assert c.post("/mcp", json=envelope, headers={api.RECOVERY_HEADER: TX}).json()[
        "result"
    ]["isError"]
    r = c.post("/mcp", json=envelope).json()["result"]
    assert not r["isError"] and r["_meta"]["scanpay/replayed"]
    assert r["structuredContent"] == restore(c, s).json()
    verify.assert_awaited_once()
    assert x.await_count == 2


@pytest.mark.parametrize(
    "fault",
    [
        "reverted",
        "unfinalized",
        "wrong_tx",
        "orphaned",
        "removed",
        "wrong_asset",
        "wrong_sender",
        "wrong_receiver",
        "other_nonce",
        "other_amount",
        "expired",
        "gap",
        "duplicate",
        "no_transfer",
        "no_authorization",
    ],
)
def test_reject_mismatched_evidence(fault):
    receipt, block, final, auth = historical(payment())
    before, after = receipt["logs"]
    recovery.check(TX, receipt, block, final, auth, 20000)
    wrong = "0x" + "f" * 64
    if fault == "reverted":
        receipt["status"] = "0x0"
    if fault == "unfinalized":
        final["number"] = "0x98"
    if fault == "wrong_tx":
        receipt["transactionHash"] = wrong
    if fault == "orphaned":
        block["hash"] = wrong
    if fault == "removed":
        before["removed"] = True
    if fault == "wrong_asset":
        after["address"] = PAYER
    if fault == "wrong_sender":
        after["topics"][1] = wrong
    if fault == "wrong_receiver":
        after["topics"][2] = wrong
    if fault == "other_nonce":
        before["topics"][2] = wrong
    if fault == "other_amount":
        after["data"] = "0x" + format(19999, "064x")
    if fault == "expired":
        block["timestamp"] = hex(int(auth["validBefore"]))
    if fault == "gap":
        after["logIndex"] = "0x9"
    if fault == "duplicate":
        receipt["logs"].extend([before, after])
    if fault == "no_transfer":
        receipt["logs"].pop()
    if fault == "no_authorization":
        receipt["logs"].pop(0)
    with pytest.raises(ledger.Stop) as ex:
        recovery.check(TX, receipt, block, final, auth, 20000)
    assert ex.value.code == 409


def test_canonical_discovery(shop):
    c, _ = shop
    manifest = c.get("/.well-known/x402").json()
    paths = c.get("/openapi.json").json()["paths"]
    assert (
        manifest["version"] == 1
        and manifest["resources"][0] == billing.URL
        and len(manifest["resources"]) == 3
    )
    for url in manifest["resources"]:
        route = url.removeprefix("https://scanpay-ob3w.onrender.com")
        post = paths[route]["post"]
        assert (
            "402" in post["responses"] and "x-payment-info" not in paths[route]["get"]
        )
        info = post["x-payment-info"]
        assert (
            info["protocols"] == [{"x402": {}}] and info["price"]["currency"] == "USD"
        )
        cents = int(info["price"]["amount"].split(".")[1])
        assert set(int(p["amount"]) for p in c.get(route).json()["accepts"]) == {
            cents * 10000
        }
    assert "/api/v1/trust/status" in c.get("/sitemap.xml").text


def test_missing_activity_does_not_block_admission(tmp_db):
    ledger.init(tmp_db, 0)
    quota = ledger.status(tmp_db, ledger.DAY, include_activity=True)
    assert quota["available"] == 1 and quota["buyer_attribution"] == "unavailable"
    assert quota["observed_payers_14d"] is None


@pytest.mark.asyncio
async def test_buyer_restart_recovers_without_purchase(shop, tmp_path, monkeypatch):
    from examples.delivery_agent import DeliveryAgent

    c, x = shop
    s = payment()
    x.side_effect = [verified(), httpx.ReadTimeout("lost reply")]
    monkeypatch.setattr(recovery, "verify", AsyncMock())

    async def first(url, body, fee, chain):
        return buy(c, body, s)

    async def recovering(url, body, transaction):
        assert url == billing.URL + "/recover"
        return restore(c, s, transaction, body)

    store = tmp_path / "client.db"
    before = DeliveryAgent(store, first, 20000)
    assert (await before.review(batch()))["action"] == "RECONCILE"
    never = AsyncMock()
    after = DeliveryAgent(store, never, 20000)
    with pytest.raises(ValueError):
        await after.recover(batch(age_s=5), TX, recovering)
    outcome = await after.recover(batch(), TX, recovering)
    assert outcome["counts"] == {"ACCEPT": 1}
    assert (
        (await after.recover(batch(), TX, never))
        == outcome
        == await after.review(batch())
    )
    assert after.receipt(batch()["order_id"])["transaction"] == TX
    assert after.health()[0]["observed"] == 1 and x.await_count == 2
    never.assert_not_awaited()


def test_simultaneous_recovery_persists_once(shop, monkeypatch, tmp_db):
    from concurrent.futures import ThreadPoolExecutor

    c, x = shop
    signed = pending(shop)
    monkeypatch.setattr(recovery, "verify", AsyncMock())
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: restore(c, signed), range(4)))
    assert all(r.status_code == 200 and r.json() == results[0].json() for r in results)
    assert x.await_count == 2
    with sqlite3.connect(tmp_db) as db:
        assert db.execute("SELECT count(*) FROM payments").fetchone() == (1,)
