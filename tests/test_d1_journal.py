"""Synthetic local tests. No remote account, wallet, or payment is used."""

import os
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

import main
from src import journal, session
from src.trust import api, billing
from tests.test_delivery_check import TX, batch, buy, mcp, payment, settled, verified


class LocalD1:
    """Run the exact D1 SQL against a second SQLite database, not a web service."""

    def __init__(self, path):
        self.path = path
        self.lost = False
        self.outage = False
        self.writes = 0

    def __call__(self, sql, params=()):
        if self.outage:
            raise journal.Unavailable()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            rows = [dict(r) for r in db.execute(sql, params)]
        if sql == journal.SWAP and rows:
            self.writes += 1
            if self.lost:
                self.lost = False
                raise journal.Unavailable()
        return rows


@pytest.fixture
def journal_store(tmp_path, monkeypatch):
    for field in list(os.environ):
        if field.startswith("SCANPAY_D1_"):
            monkeypatch.delenv(field)
    src = tmp_path / "source.db"
    monkeypatch.setattr(main, "DB_PATH", str(src))
    monkeypatch.setattr(main, "PAYMENT_MODE", "mainnet")
    monkeypatch.setenv("SCANPAY_TRUST_ENABLED", "1")
    monkeypatch.setattr(main, "onchain_revenue", AsyncMock(return_value=None))
    main.init_db()
    with closing(sqlite3.connect(src)) as db, db:
        db.execute("UPDATE trust_epoch SET born=0")
    remote = LocalD1(tmp_path / "other-server.db")
    monkeypatch.setattr(journal, "query", remote)
    monkeypatch.setenv("SCANPAY_D1_ACCOUNT", secrets.token_hex(16))
    monkeypatch.setenv("SCANPAY_D1_DATABASE", "00000000-0000-0000-0000-000000000001")
    monkeypatch.setenv("SCANPAY_D1_TOKEN", secrets.token_hex(24))
    monkeypatch.setenv("SCANPAY_D1_KEY", secrets.token_hex(32))
    journal.provision(src)
    src.unlink()
    return remote


def test_real_app_replacement_and_mcp_replay(journal_store, monkeypatch, tmp_path):
    exchange = AsyncMock(side_effect=[verified(), settled()])
    monkeypatch.setattr(billing, "exchange", exchange)
    signed = payment()
    with TestClient(main.app) as client:
        result = buy(client, batch(), signed)
        assert result.status_code == 200
        assert main.mark_payment_used(TX) is False
        main.store_payment("test-legacy", "synthetic", 20_000, "base")
        assert main.mark_payment_used("test-legacy")
        main.record_scan("test-legacy", "python", "synthetic", 1, "HIGH")
        voucher = session.create_session_voucher(main.DB_PATH, "deposit", "synthetic")
        assert (
            session.consume_session_credit(main.DB_PATH, voucher["session_token"])[1]
            == 9
        )
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "replacement.db"))
    with TestClient(main.app) as new:
        retry = mcp(new, batch(), signed)
        assert retry["_meta"]["scanpay/replayed"] is True
        assert retry["structuredContent"] == result.json()
        assert retry["_meta"]["x402/payment-response"] == settled()
        assert buy(new, batch(age_s=39), signed).status_code == 409
        assert main.mark_payment_used("test-legacy") is False
        assert new.get(api.STATUS).json()["capacity"]["completed_today"] == 1
        counters = new.get("/api/v1/stats").json()["telemetry"]
        assert (
            counters["total_scans_processed"],
            counters["settled_x402_payments"],
            counters["matched_scan_payments"],
            counters["active_session_vouchers"],
        ) == (1, 2, 1, 1)
        assert (
            session.get_session_voucher(main.DB_PATH, voucher["session_token"])[
                "remaining_credits"
            ]
            == 9
        )
        with pytest.raises(ValueError):
            session.create_session_voucher(main.DB_PATH, "deposit", "synthetic")
    assert [c.args[0] for c in exchange.await_args_list] == ["verify", "settle"]
    assert not Path(main.DB_PATH).exists()
    data = journal_store.path.read_bytes()
    for value in (TX, voucher["session_token"], "test-legacy", "synthetic"):
        assert value.encode() not in data


def test_missing_reservation_response_never_settles_twice(journal_store, monkeypatch):
    exchange = AsyncMock(side_effect=[verified(), httpx.ReadTimeout("fixture")])
    monkeypatch.setattr(billing, "exchange", exchange)
    signed = payment()
    with TestClient(main.app) as before:
        assert buy(before, batch(), signed).status_code == 503
    with TestClient(main.app) as after:
        assert buy(after, batch(), signed).status_code == 409
        assert after.get(api.STATUS).json()["capacity"]["pending_today"] == 1
    assert exchange.await_count == 2


def test_outage_before_checkout(journal_store, monkeypatch):
    exchange = AsyncMock(side_effect=AssertionError("no external call"))
    monkeypatch.setattr(billing, "exchange", exchange)
    with TestClient(main.app) as client:
        journal_store.outage = True
        assert buy(client, batch(), payment()).status_code == 503
        assert client.get(api.STATUS).status_code == 503
        assert client.get("/api/v1/stats").json()["status"] == "degraded"
        assert not Path(main.DB_PATH).exists()
    exchange.assert_not_awaited()


def test_cas_conflict_preserves_first_writer(journal_store):
    with pytest.raises(journal.Unavailable), journal.connect(main.DB_PATH) as stale:
        stale.execute("INSERT INTO payments VALUES('loser','payer',1,'base',0,1)")
        stale.commit()
        main.store_payment("winner", "payer", 1, "base")
    assert main.check_payment("winner")
    with journal.connect(main.DB_PATH, readonly=True) as db:
        assert db.execute("SELECT tx_signature FROM payments").fetchall() == [
            ("winner",)
        ]


def test_ambiguous_commit_keeps_used_marker(journal_store):
    main.store_payment("used", "payer", 1, "base")
    journal_store.lost = True
    with pytest.raises(journal.Unavailable):
        main.mark_payment_used("used")
    assert not main.mark_payment_used("used")


@pytest.mark.parametrize(
    "change", ["missing", "tampered", "revision", "wrong-key", "no-token"]
)
def test_invalid_store_cannot_be_reinitialized(journal_store, monkeypatch, change):
    if change == "wrong-key":
        monkeypatch.setenv("SCANPAY_D1_KEY", secrets.token_hex(32))
    elif change == "no-token":
        monkeypatch.delenv("SCANPAY_D1_TOKEN")
    else:
        with closing(sqlite3.connect(journal_store.path)) as db, db:
            db.execute(
                {
                    "missing": "DELETE FROM scanpay_state",
                    "tampered": "UPDATE scanpay_state SET sealed='bad'",
                    "revision": "UPDATE scanpay_state SET revision=revision+1",
                }[change]
            )
    with pytest.raises(journal.Unavailable):
        main.init_db()
    assert not Path(main.DB_PATH).exists()


def test_read_only_and_failed_transactions_leave_revision_unchanged(journal_store):
    old = journal.read()
    with TestClient(main.app) as client:
        assert client.get(api.STATUS).status_code == 200
    with pytest.raises(ValueError), journal.connect(main.DB_PATH) as con:
        con.execute("UPDATE trust_epoch SET born=1")
        con.commit()
        raise ValueError()
    assert journal.read() == old
    assert journal_store.writes == 0


def test_reimport_cannot_overwrite(journal_store, tmp_path):
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(journal.read()[1])
        db.execute("VACUUM INTO ?", (str(tmp_path / "copy.db"),))
    main.store_payment("existing", "payer", 1, "base")
    with pytest.raises(sqlite3.IntegrityError):
        journal.provision(tmp_path / "copy.db")
    assert main.check_payment("existing")


def test_transport_error_is_redacted(monkeypatch):
    for field, value in zip(
        journal.FIELDS,
        [
            secrets.token_hex(16),
            "00000000-0000-0000-0000-000000000001",
            secrets.token_hex(24),
            secrets.token_hex(32),
        ],
    ):
        monkeypatch.setenv("SCANPAY_D1_" + field, value)

    def reject(self, url, **args):
        assert url.startswith("https://api.cloudflare.com/client/v4/accounts/")
        assert args["json"] == {"sql": journal.READ, "params": []}
        assert not self.follow_redirects and not self.trust_env
        raise httpx.ConnectError("TEST_PRIVATE_VALUE")

    monkeypatch.setattr(httpx.Client, "post", reject)
    with pytest.raises(journal.Unavailable) as exc:
        journal.read()
    assert "TEST_PRIVATE_VALUE" not in str(exc.value)


def test_two_process_replacement(tmp_path):
    """Lose all local state. Keep only an encrypted D1 fixture and client input."""
    import json
    import subprocess
    import sys

    worker = r"""
import json, os, sqlite3, sys, time
from pathlib import Path
from contextlib import closing
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from src import journal
from src.trust import billing, api
from tests.test_delivery_check import verified, settled, buy, mcp, payment, batch
from tests.test_d1_journal import LocalD1
import main
folder, phase = Path(sys.argv[1]), sys.argv[2]
remote = LocalD1(folder / 'emulated-cloud.db')
journal.query = remote
main.DB_PATH = str(folder / (phase + '.db'))
billing.exchange = AsyncMock(side_effect=[verified(),settled()] if phase == 'first'
                             else AssertionError('duplicate settlement'))
# Create the local source only in process one, before cutover.
if phase == 'first':
    env = {k:os.environ.pop(k) for k in list(os.environ) if k.startswith('SCANPAY_D1_')}
    main.init_db()
    with closing(sqlite3.connect(main.DB_PATH)) as conn, conn:
        conn.execute('UPDATE trust_epoch SET born=?',(int(time.time())-86400,))
    os.environ.update(env)
    journal.provision(main.DB_PATH)
    Path(main.DB_PATH).unlink()
with patch("socket.socket.connect", side_effect=AssertionError("no network")), TestClient(main.app) as c:
    if phase == 'first':
        signed = payment()
        output = buy(c,batch(),signed)
        assert output.status_code == 200
        assert billing.exchange.await_count == 2
        (folder / 'client.json').write_text(json.dumps([signed, output.json(),output.headers['PAYMENT-RESPONSE']]))
    else:
        signed, expected, receipt = json.loads((folder / 'client.json').read_text())
        out = buy(c,batch(),signed)
        assert out.status_code == 200 and out.json()==expected
        assert out.headers['PAYMENT-RESPONSE']==receipt
        assert out.headers['X-ScanPay-Replayed']=='true'
        assert mcp(c,batch(),signed)['_meta']['scanpay/replayed'] is True
        assert buy(c,batch(age_s=40),signed).status_code == 409
        billing.exchange.assert_not_awaited()
    assert not Path(main.DB_PATH).exists()
    print(json.dumps([os.getpid(),billing.exchange.await_count,c.get(api.STATUS).json()['capacity']['store_since']]))
"""
    env = {
        k: v
        for k, v in os.environ.items()
        if k in {"PYTHONPATH", "PATH", "HOME", "SYSTEMROOT"}
    }
    env.update(
        SCANPAY_D1_ACCOUNT=secrets.token_hex(16),
        SCANPAY_D1_DATABASE="00000000-0000-0000-0000-000000000002",
        SCANPAY_D1_TOKEN=secrets.token_hex(24),
        SCANPAY_D1_KEY=secrets.token_hex(32),
        SCANPAY_TRUST_ENABLED="1",
        SCANPAY_PAYMENT_MODE="mainnet",
    )
    snapshots = []
    for phase in ("first", "second"):
        result = subprocess.run(
            [sys.executable, "-B", "-c", worker, str(tmp_path), phase],
            env=env,
            capture_output=True,
            text=True,
            timeout=35,
            check=False,
        )
        assert result.returncode == 0, result.stderr[-1300:]
        snapshots.append(json.loads(result.stdout.strip().splitlines()[-1]))
    first, second = snapshots
    assert first[0] != second[0]
    assert first[1] == 2 and second[1] == 0
    assert first[2] == second[2]


@pytest.mark.parametrize("fault", ["403", "redirect", "partial", "bad", "ok"])
def test_d1_http_envelope(monkeypatch, fault):
    for field, value in zip(
        journal.FIELDS,
        [
            secrets.token_hex(16),
            "00000000-0000-0000-0000-000000000003",
            secrets.token_hex(24),
            secrets.token_hex(32),
        ],
    ):
        monkeypatch.setenv("SCANPAY_D1_" + field, value)
    seen = []

    def mock_post(self, url, **kwargs):
        seen.append(url)
        assert kwargs["json"] == {"sql": journal.SWAP, "params": ["synthetic", "5"]}
        req = httpx.Request("POST", url)
        if fault == "403":
            return httpx.Response(403, request=req)
        if fault == "redirect":
            return httpx.Response(
                307, headers={"location": "https://example.invalid/"}, request=req
            )
        if fault == "bad":
            return httpx.Response(200, content=b"not JSON", request=req)
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": [
                    {"success": fault != "partial", "results": [{"revision": 6}]}
                ],
            },
            request=req,
        )

    monkeypatch.setattr(httpx.Client, "post", mock_post)
    if fault == "ok":
        assert journal.query(journal.SWAP, ["synthetic", "5"]) == [{"revision": 6}]
    else:
        with pytest.raises(journal.Unavailable):
            journal.query(journal.SWAP, ["synthetic", "5"])
    assert len(seen) == 1


def test_required_mode_without_keys_never_opens_local_db(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANPAY_LEDGER_BACKEND", "d1")
    for k in list(os.environ):
        if k.startswith("SCANPAY_D1_"):
            monkeypatch.delenv(k)
    with pytest.raises(journal.Unavailable), journal.connect(tmp_path / "unused.db"):
        pytest.fail("Unexpected local fallback")
    assert not (tmp_path / "unused.db").exists()


def test_capacity_reserve_refuses_paid_call(journal_store, monkeypatch):
    monkeypatch.setattr(journal, "RESERVE", journal.MAX_IMAGE)
    exchange = AsyncMock(side_effect=AssertionError("no charge allowed"))
    monkeypatch.setattr(billing, "exchange", exchange)
    with TestClient(main.app) as client:
        reply = buy(client, batch(), payment())
        assert reply.status_code == 503 and reply.json()["authorize_payment"] is False
    exchange.assert_not_awaited()
