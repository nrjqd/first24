"""Recorded runs: real agent runs saved to JSON so visitors can inspect them without an API key.

    python -m first24.seed export <case-id> [<case-id> ...]
"""
from __future__ import annotations

import json
import sys
import time
import uuid

from .config import Settings
from .store import Store, canonical, chain_hash

_CASE = ("cve", "component", "detected_at", "outcome", "report", "created")


def _insert_case(db, cid, pid, ws, case, evidence, events, extra_event=None):
    j = lambda v: json.dumps(v, ensure_ascii=False) if v is not None else None
    db.execute("INSERT INTO cases(id,product_id,workspace,cve,component,state,phase,detected_at,outcome,report,recorded,created)"
               " VALUES(?,?,?,?,?,'waiting','decision',?,?,?,1,?)",
               (cid, pid, ws, case["cve"], j(case["component"]), case["detected_at"], j(case["outcome"]), j(case["report"]), case["created"]))
    for e in evidence:
        db.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?)",
                   (cid, *(e[k] for k in ("id", "kind", "locator", "content", "raw", "sha256", "actor", "created"))))
    prev = ""
    rows = [(e["ts"], e["type"], e["payload"]) for e in events] + ([(time.time(), *extra_event)] if extra_event else [])
    for ts, type_, payload in rows:
        body = canonical(payload)
        h = chain_hash(prev, cid, ts, type_, body)
        db.execute("INSERT INTO events(case_id,ts,type,payload,prev,hash) VALUES(?,?,?,?,?,?)", (cid, ts, type_, body, prev, h))
        prev = h


def _insert_product(db, pid, ws, p):
    db.execute("INSERT INTO products(id,workspace,name,version,components,source,meta,scan_state,scan_note,scanned_at,created)"
               " VALUES(?,?,?,?,?,?,?,'copy',?,?,?)",
               (pid, ws, p["name"], p["version"], json.dumps(p["components"]), json.dumps(p["source"]), json.dumps(p["meta"]),
                p["scan_note"], p["scanned_at"], p["created"]))


def load_all(store: Store, settings: Settings) -> int:
    n = 0
    for f in sorted(settings.seed_dir.glob("*.json")):
        d = json.loads(f.read_text("utf-8"))
        pid = "seed_" + f.stem
        if store.product(pid):
            continue
        with store.tx() as db:
            _insert_product(db, pid, "public", d["product"])
            for i, c in enumerate(d["cases"]):
                _insert_case(db, f"{pid}_{i}", pid, "public", c["case"], c["evidence"], c["events"])
                n += 1
    return n


def copy_case(store: Store, case: dict, ws: str) -> str:
    """A visitor's own copy of a recorded case. The clock restarts now so the deadlines are live."""
    product = store.product(case["product_id"])
    pid = f"copy_{case['product_id']}_{uuid.uuid5(uuid.NAMESPACE_OID, ws).hex[:12]}"
    cid = "c_" + uuid.uuid4().hex[:12]
    existing = store.db.execute("SELECT id FROM cases WHERE product_id=? AND cve=?", (pid, case["cve"])).fetchone()
    if existing:
        return existing["id"]
    with store.tx() as db:
        if not db.execute("SELECT 1 FROM products WHERE id=?", (pid,)).fetchone():
            _insert_product(db, pid, ws, product)
        _insert_case(db, cid, pid, ws, {**case, "detected_at": time.time(), "created": time.time()}, store.evidence(case["id"]), store.events(case["id"]),
                     ("case.copied", {"from": case["id"], "note": "Agent work was recorded earlier. The deadline clock starts at this copy."}))
    return cid


def export(store: Store, settings: Settings, cids: list[str]) -> str:
    cases = [store.case(c) for c in cids]
    p = store.product(cases[0]["product_id"])
    for c in cases:
        if not store.verify_chain(c["id"])["ok"]:
            raise SystemExit(f"{c['id']}: the event chain is broken, refusing to export")
        if c["outcome"] is None:
            raise SystemExit(f"{c['id']} has no result yet")
    doc = {"product": {k: p[k] for k in ("name", "version", "components", "source", "meta", "scan_note", "scanned_at", "created")},
           "cases": [{"case": {k: c[k] for k in _CASE}, "events": [{k: e[k] for k in ("ts", "type", "payload")} for e in store.events(c["id"]) if not e["type"].startswith("human.")],
                      "evidence": [{k: v for k, v in e.items() if k != "case_id"} for e in store.evidence(c["id"])]} for c in cases]}
    settings.seed_dir.mkdir(exist_ok=True)
    out = settings.seed_dir / f"{p['source']['name'] if p['source'] and p['source'].get('name') else p['id']}.json"
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=1), "utf-8")
    return str(out)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] != "export":
        raise SystemExit(__doc__)
    s = Settings()
    print(export(Store(s.db_path), s, sys.argv[2:]))
