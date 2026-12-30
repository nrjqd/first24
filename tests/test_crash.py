"""Crash recovery: stop at every single step, including by killing a real process."""
import os
import signal
import subprocess
import sys
import time

import pytest
from fakes import FakeFeeds, ScriptedLLM, happy

from first24 import engine
from first24.config import ROOT
from first24.store import LeaseLost


class Crash(BaseException):
    """Not an Exception, so no handler in the app can swallow it, like a real kill."""


def baseline(store, settings, cid):
    c = store.claim("w0", 5)
    engine.run_case(store, c, "w0", ScriptedLLM(happy()), FakeFeeds(), settings)
    done = store.case(cid)
    return done["outcome"], done["report"], [(e["id"], e["sha256"]) for e in store.evidence(cid)]


# The happy path writes exactly 16 journal entries. Crash before and after each one.
@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("n", range(1, 17))
def test_crash_at_every_commit_gives_the_same_result(tmp_path, n, when):
    from fakes import COMPONENT

    from first24.config import Settings
    from first24.store import Store

    def fresh(name):
        s = Settings(data_dir=tmp_path / name, max_turns=8)
        st = Store(s.db_path)
        pid = st.add_product("ws", "Hub", "3.2.0", [COMPONENT], {"kind": "sample", "name": "homehub"})
        return s, st, st.open_case(st.product(pid), "CVE-2021-44228", {**COMPONENT, "osv_id": "x"})

    s0, st0, c0 = fresh("clean")
    want = baseline(st0, s0, c0)
    s, st, cid = fresh("crash")
    real, count = st.commit_step, 0

    def commit(*a, **k):
        nonlocal count
        count += 1
        if count == n and when == "before":
            raise Crash
        real(*a, **k)
        if count == n and when == "after":
            raise Crash

    st.commit_step = commit
    llm = ScriptedLLM(happy())
    with pytest.raises(Crash):
        engine.run_case(st, st.claim("w1", 5), "w1", llm, FakeFeeds(), s)
    assert st.case(cid)["state"] == "running"
    st.commit_step = real
    st.db.execute("UPDATE cases SET lease_until=0")
    engine.run_case(st, st.claim("w2", 5), "w2", llm, FakeFeeds(), s)
    assert any(e["type"] == "worker.recovered" for e in st.events(cid))
    done = st.case(cid)
    assert (done["outcome"], done["report"], [(e["id"], e["sha256"]) for e in st.evidence(cid)]) == want
    assert st.verify_chain(cid)["ok"]
    # At most the one call that was in flight is ever repeated.
    calls = [x[:2] for x in llm.seen]
    assert len(calls) - len(set(calls)) <= (1 if when == "before" else 0)


def test_replayed_history_is_identical(store, settings, case):
    """The API rejects edited histories, so a rebuilt one must match byte for byte."""
    clean = ScriptedLLM(happy())
    engine.run_case(store, store.claim("w1", 5), "w1", clean, FakeFeeds(), settings)
    store.db.execute("DELETE FROM journal WHERE key='refuter.1.model' OR key='refuter.1.tools' OR key LIKE 'reporter%'")
    store.db.execute("UPDATE cases SET outcome=NULL, report=NULL, state='queued'")
    again = ScriptedLLM(happy())
    engine.run_case(store, store.claim("w2", 5), "w2", again, FakeFeeds(), settings)
    assert again.seen[0] == next(x for x in clean.seen if x[:2] == ("refuter", 1))


def test_a_worker_that_lost_its_lease_cannot_write(store, settings, case):
    store.claim("old", 5)
    store.db.execute("UPDATE cases SET lease_until=0")
    store.claim("new", 5)
    with pytest.raises(LeaseLost):
        store.commit_step(case, "x", "old", {})
    assert store.journaled(case, "x") is None


def test_two_workers_never_share_a_case(store, case):
    assert store.claim("a", 5) and store.claim("b", 5) is None


CHILD = """
import sys, time
sys.path[:0] = [r"{root}", r"{root}/tests"]
from pathlib import Path
from fakes import FakeFeeds, ScriptedLLM, happy
from first24 import engine
from first24.config import Settings
from first24.store import Store
s = Settings(data_dir=Path(sys.argv[1]), max_turns=8)
st = Store(s.db_path)
def slow(role, turn):
    if (role, turn) == ("refuter", 1):
        print("inside", flush=True)
        time.sleep(60)
engine.run_case(st, st.claim("child", 1), "child", ScriptedLLM(happy(), hook=slow), FakeFeeds(), s)
"""


def test_killing_a_real_process_mid_call(store, settings, case):
    p = subprocess.Popen([sys.executable, "-c", CHILD.format(root=ROOT.as_posix()), str(settings.data_dir)], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "inside"
    p.kill() if os.name == "nt" else os.kill(p.pid, signal.SIGKILL)
    p.wait(10)
    before = store.journal_size(case)
    assert before > 5
    time.sleep(1.1)  # the dead worker's lease runs out by itself
    llm = ScriptedLLM(happy())
    engine.run_case(store, store.claim("w2", 5), "w2", llm, FakeFeeds(), settings)
    assert llm.seen[0][:2] == ("refuter", 1)
    assert store.case(case)["outcome"]["recommendation"] == "affected" and store.verify_chain(case)["ok"]


def test_the_worker_ends_when_the_web_process_does(tmp_path):
    env = {**os.environ, "FIRST24_DATA": str(tmp_path), "ANTHROPIC_API_KEY": ""}
    p = subprocess.Popen([sys.executable, "-m", "first24.worker", "--child"], cwd=ROOT, env=env, stdin=subprocess.PIPE)
    time.sleep(2.5)
    assert p.poll() is None  # it stays up while the pipe is open
    p.stdin.close()
    assert p.wait(timeout=5) == 0
