"""Offline recovery tests. The live application does not import this store."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import sqlite3

import pytest

from staging.quick_recovery import Binding, SCHEMA, Store


def digest(text):
    return sha256(text.encode()).digest()


ORDER = Binding(digest("intent"), digest("request"), digest("owner"))
KEY = digest("test only")
RECEIPT = digest("chain:transfer")


class Local(sqlite3.Connection):
    def execute(self, sql, args=()):
        return super().execute(sql.replace("%s", "?"), args)


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "stage.db"
    with closing(Local(path)) as db, db:
        db.execute(SCHEMA)
    return path


def reserve(db, order=ORDER, now=1):
    return Store(db, KEY).stage(order, findings=2, risk_score=40, now=now, expires_at=now+99)


def test_race(database):
    def attempt(_):
        with closing(Local(database)) as db, db:
            return reserve(db)
    with ThreadPoolExecutor(2) as threads:
        assert sorted(threads.map(attempt, range(2))) == [False, True]


def test_reconnect_and_binding(database):
    with closing(Local(database)) as db, db:
        assert reserve(db)
        store = Store(db, KEY)
        assert store.recover(ORDER, now=2) is None
        for field in ("intent", "request_digest", "recovery_secret"):
            wrong = replace(ORDER, **{field: digest("other")})
            assert not store.confirm_verified(wrong, receipt_digest=RECEIPT, now=3)
        assert store.confirm_verified(ORDER, receipt_digest=RECEIPT, now=3)
    with closing(Local(database)) as db, db:
        store = Store(db, KEY)
        assert store.recover(ORDER, now=4) == {"findings": 2, "risk_score": 40}
        for field in ("intent", "request_digest", "recovery_secret"):
            assert store.recover(replace(ORDER, **{field: digest("other")}), now=4) is None
        assert Store(db, digest("wrong key")).recover(ORDER, now=4) is None


def test_collision_and_expiry(database):
    other = replace(ORDER, intent=digest("other"))
    with closing(Local(database)) as db, db:
        store = Store(db, KEY)
        assert reserve(db) and reserve(db, other)
        for _ in range(2):
            assert store.confirm_verified(ORDER, receipt_digest=RECEIPT, now=2)
        assert not store.confirm_verified(ORDER, receipt_digest=digest("new"), now=3)
        assert not store.confirm_verified(other, receipt_digest=digest("new"), now=100)
        assert store.recover(ORDER, now=100) is None
        store.purge(now=100)
        assert not reserve(db, now=101)
        assert db.execute("SELECT COUNT(summary) FROM scanpay_stage_quick_v1").fetchone() == (0,)
        third = replace(ORDER, intent=digest("third"))
        assert reserve(db, third, now=101)
        with pytest.raises(sqlite3.IntegrityError):
            store.confirm_verified(third, receipt_digest=RECEIPT, now=102)


def test_reject_non_summary_and_invalid_binding(database):
    with closing(Local(database)) as db, db:
        store = Store(db, KEY)
        for bad in (True, -1, "source", {"snippet": "test"}):
            with pytest.raises(ValueError):
                store.stage(ORDER, findings=bad, risk_score=0, now=1, expires_at=22)
        with pytest.raises(ValueError):
            reserve(db, replace(ORDER, recovery_secret=b""))
        with pytest.raises(ValueError):
            store.stage(ORDER, findings=0, risk_score=0, now=1, expires_at=1)
        assert repr(ORDER) == "Binding()"
        assert db.execute("SELECT COUNT(*) FROM scanpay_stage_quick_v1").fetchone() == (0,)
