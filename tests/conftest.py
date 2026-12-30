import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from fakes import COMPONENT, FakeFeeds

from first24 import engine
from first24.config import Settings
from first24.store import Store


@pytest.fixture
def settings(tmp_path):
    return Settings(data_dir=tmp_path, daily_usd=5, case_usd=2, max_turns=8, lease_seconds=5)


@pytest.fixture
def store(settings):
    return Store(settings.db_path)


@pytest.fixture
def case(store):
    pid = store.add_product("ws", "Hub", "3.2.0", [COMPONENT], {"kind": "sample", "name": "homehub"}, {"manufacturer": "Acme", "member_states": "Germany"})
    return store.open_case(store.product(pid), "CVE-2021-44228", {**COMPONENT, "osv_id": "GHSA-jfh8-c2jp-5v3q"})


@pytest.fixture
def run(store, settings):
    def go(llm, owner="w1", ttl=5):
        c = store.claim(owner, ttl)
        assert c, "nothing to claim"
        engine.run_case(store, c, owner, llm, FakeFeeds(), settings)
        return store.case(c["id"])
    return go


@pytest.fixture
def expire(store):
    def go(cid):
        store.db.execute("UPDATE cases SET lease_until=?, not_before=0 WHERE id=?", (time.time() - 1, cid))
    return go
