"""The worker process: scans products and runs cases. Safe to kill at any moment."""
from __future__ import annotations

import os
import sys
import threading
import time
import traceback
import uuid

from . import engine
from .config import Settings
from .feeds import Feeds
from .llm import Claude
from .store import Store

THREADS = 3


def stop_with_parent() -> None:
    """The web process holds the other end of stdin. It closes when that process ends, however it ends."""
    sys.stdin.buffer.read()
    os._exit(0)


def main() -> None:
    if "--child" in sys.argv:
        threading.Thread(target=stop_with_parent, daemon=True).start()
    settings = Settings()
    store = Store(settings.db_path)
    feed = Feeds(store)
    llm = Claude(settings) if settings.llm_ready else None
    name = f"w{os.getpid()}-{uuid.uuid4().hex[:4]}"

    def beat():
        store.kv_set("worker", {"name": name, "pid": os.getpid(), "at": time.time()})

    beat()
    hb = engine.Heartbeat(store, settings.lease_seconds, beat)
    hb.start()

    def cases(n):
        owner = f"{name}-{n}"
        while True:
            try:
                case = store.claim(owner, settings.lease_seconds)
                if case is None:
                    time.sleep(0.5)
                    continue
                hb.active[case["id"]] = owner
                try:
                    engine.run_case(store, case, owner, llm, feed, settings)
                finally:
                    hb.active.pop(case["id"], None)
            except Exception:  # noqa: BLE001 - keep the thread alive; the lease expires and the case is retried
                traceback.print_exc()
                time.sleep(2)

    for n in range(THREADS):
        threading.Thread(target=cases, args=(n,), daemon=True).start()
    while True:
        try:
            product = store.next_scan(settings.rescan_seconds)
            if product:
                engine.scan(store, feed, settings, product)
                continue
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        time.sleep(0.7)


if __name__ == "__main__":
    main()
