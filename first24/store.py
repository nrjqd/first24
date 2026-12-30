"""Durable state: journal, evidence, hash-chained events and case leases, all in SQLite.

The journal is what makes a crash harmless. Every side effect (a model call, a tool
call, a decision) is a named step. A step's result, the evidence it produced and the
events it emitted are committed in ONE transaction, so after a crash a step either
happened completely or not at all.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS products(
  id TEXT PRIMARY KEY, workspace TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  components TEXT NOT NULL, source TEXT, meta TEXT NOT NULL DEFAULT '{}',
  scan_state TEXT NOT NULL DEFAULT 'queued', scan_note TEXT, scanned_at REAL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, product_id TEXT NOT NULL REFERENCES products(id), workspace TEXT NOT NULL,
  cve TEXT NOT NULL, component TEXT NOT NULL, state TEXT NOT NULL, phase TEXT NOT NULL,
  lease_owner TEXT, lease_until REAL NOT NULL DEFAULT 0, not_before REAL NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0, detected_at REAL NOT NULL, aware_at REAL, fix_at REAL,
  outcome TEXT, report TEXT, human TEXT, note TEXT, recorded INTEGER NOT NULL DEFAULT 0,
  created REAL NOT NULL, UNIQUE(product_id, cve));
CREATE INDEX IF NOT EXISTS cases_queue ON cases(state, not_before, lease_until);
CREATE TABLE IF NOT EXISTS journal(
  case_id TEXT NOT NULL, key TEXT NOT NULL, payload TEXT NOT NULL, created REAL NOT NULL,
  PRIMARY KEY(case_id, key));
CREATE TABLE IF NOT EXISTS evidence(
  case_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, locator TEXT NOT NULL,
  content TEXT NOT NULL, raw TEXT NOT NULL, sha256 TEXT NOT NULL, actor TEXT NOT NULL,
  created REAL NOT NULL, PRIMARY KEY(case_id, id));
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, ts REAL NOT NULL, type TEXT NOT NULL,
  payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_case ON events(case_id, seq);
CREATE TABLE IF NOT EXISTS http_cache(url TEXT PRIMARY KEY, body TEXT NOT NULL, fetched REAL NOT NULL);
CREATE TABLE IF NOT EXISTS spend(day TEXT PRIMARY KEY, usd REAL NOT NULL DEFAULT 0, calls INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

RUNNABLE = ("queued", "running")


class LeaseLost(RuntimeError):
    """Another worker owns this case now; whatever we were about to write is discarded."""


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def chain_hash(prev: str, case_id: str, ts: float, type_: str, payload: str) -> str:
    return hashlib.sha256(f"{prev}|{case_id}|{ts!r}|{type_}|{payload}".encode()).hexdigest()


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self.db.executescript(SCHEMA)

    @property
    def db(self) -> sqlite3.Connection:
        con = getattr(self._local, "con", None)
        if con is None:
            con = sqlite3.connect(self.path, timeout=20, isolation_level=None)
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=FULL")  # a committed step must survive power loss
            con.execute("PRAGMA foreign_keys=ON")
            self._local.con = con
        return con

    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield self.db
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    # -- products and cases -------------------------------------------------
    def add_product(self, workspace, name, version, components, source=None, meta=None, ready=True) -> str:
        pid = "p_" + uuid.uuid4().hex[:12]
        self.db.execute(
            "INSERT INTO products(id,workspace,name,version,components,source,meta,scan_state,created) VALUES(?,?,?,?,?,?,?,?,?)",
            (pid, workspace, name, version, json.dumps(components), json.dumps(source) if source else None,
             json.dumps(meta or {}), "queued" if ready else "uploading", time.time()))
        return pid

    def delete_product(self, pid) -> None:
        self.db.execute("DELETE FROM products WHERE id=? AND NOT EXISTS(SELECT 1 FROM cases WHERE product_id=?)", (pid, pid))

    def product(self, pid):
        row = self.db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
        return self._decode(row, "components", "source", "meta")

    def products(self, workspace):
        rows = self.db.execute("SELECT * FROM products WHERE workspace IN (?, 'public') ORDER BY created DESC", (workspace,))
        return [self._decode(r, "components", "source", "meta") for r in rows]

    def open_case(self, product, cve, component, state="queued") -> str | None:
        """Idempotent: one case per product and CVE, however often the monitor runs."""
        cid = "c_" + uuid.uuid4().hex[:12]
        now = time.time()
        with self.tx() as db:
            cur = db.execute(
                "INSERT OR IGNORE INTO cases(id,product_id,workspace,cve,component,state,phase,detected_at,created)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (cid, product["id"], product["workspace"], cve, json.dumps(component), state, "intake", now, now))
            if not cur.rowcount:
                return None
            self._event(db, cid, "case.opened", {"cve": cve, "component": component["purl"], "product": product["name"]})
        return cid

    def case(self, cid):
        row = self.db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
        return self._decode(row, "component", "outcome", "report", "human")

    def cases(self, workspace):
        rows = self.db.execute("SELECT * FROM cases WHERE workspace IN (?, 'public') ORDER BY created DESC", (workspace,))
        return [self._decode(r, "component", "outcome", "report", "human") for r in rows]

    @staticmethod
    def _decode(row, *fields):
        if row is None:
            return None
        out = dict(row)
        for f in fields:
            out[f] = json.loads(out[f]) if out[f] else None
        return out

    def live_cases(self, workspace) -> int:
        """Cases in this workspace that used or will use the AI (copies of recorded runs are free)."""
        return self.db.execute("SELECT COUNT(*) FROM cases WHERE workspace=? AND recorded=0 AND state!='held'", (workspace,)).fetchone()[0]

    def next_scan(self, every: float):
        """Claim one product that is new or due for another look."""
        now = time.time()
        with self.tx() as db:
            row = db.execute("SELECT id FROM products WHERE workspace!='public' AND scan_state!='copy' AND (scan_state='queued'"
                             " OR (scan_state='scanning' AND scanned_at<?) OR (scan_state IN ('ok','error') AND scanned_at<?))"
                             " ORDER BY scanned_at LIMIT 1", (now - 180, now - every)).fetchone()
            if row is None:
                return None
            db.execute("UPDATE products SET scan_state='scanning', scanned_at=? WHERE id=?", (now, row["id"]))
        return self.product(row["id"])

    def scan_done(self, pid, state, note) -> None:
        self.db.execute("UPDATE products SET scan_state=?, scan_note=?, scanned_at=? WHERE id=?", (state, note, time.time(), pid))

    # -- leases -------------------------------------------------------------
    def claim(self, owner: str, ttl: float):
        """Take the oldest runnable case whose lease has expired. A crashed worker's
        lease simply runs out, which is how its case gets picked up again."""
        now = time.time()
        with self.tx() as db:
            row = db.execute(
                "SELECT id, state, lease_owner FROM cases WHERE state IN ('queued','running') AND lease_until<? AND not_before<=?"
                " ORDER BY created LIMIT 1", (now, now)).fetchone()
            if row is None:
                return None
            db.execute("UPDATE cases SET state='running', lease_owner=?, lease_until=? WHERE id=?",
                       (owner, now + ttl, row["id"]))
            if row["state"] == "running" and row["lease_owner"]:
                steps = db.execute("SELECT COUNT(*) FROM journal WHERE case_id=?", (row["id"],)).fetchone()[0]
                self._event(db, row["id"], "worker.recovered",
                            {"previous": row["lease_owner"], "by": owner, "steps_replayed": steps})
        return self.case(row["id"])

    def renew(self, cid, owner, ttl) -> None:
        cur = self.db.execute("UPDATE cases SET lease_until=? WHERE id=? AND lease_owner=?", (time.time() + ttl, cid, owner))
        if not cur.rowcount:
            raise LeaseLost(cid)

    def update_case(self, cid, owner=None, event=None, **fields) -> None:
        for f in ("outcome", "report", "human", "component"):
            if f in fields and fields[f] is not None:
                fields[f] = json.dumps(fields[f], ensure_ascii=False)
        sets = ",".join(f"{k}=?" for k in fields)
        with self.tx() as db:
            self._fence(db, cid, owner)
            if sets:
                db.execute(f"UPDATE cases SET {sets} WHERE id=?", (*fields.values(), cid))
            if event:
                self._event(db, cid, *event)

    @staticmethod
    def _fence(db, cid, owner):
        if owner is None:
            return
        row = db.execute("SELECT lease_owner FROM cases WHERE id=?", (cid,)).fetchone()
        if row is None or row["lease_owner"] != owner:
            raise LeaseLost(cid)

    # -- journal ------------------------------------------------------------
    def journaled(self, cid, key):
        row = self.db.execute("SELECT payload FROM journal WHERE case_id=? AND key=?", (cid, key)).fetchone()
        return json.loads(row["payload"]) if row else None

    def commit_step(self, cid, key, owner, payload, evidence=(), events=(), usd=0.0) -> None:
        now = time.time()
        with self.tx() as db:
            self._fence(db, cid, owner)
            db.execute("INSERT INTO journal(case_id,key,payload,created) VALUES(?,?,?,?)",
                       (cid, key, json.dumps(payload, ensure_ascii=False), now))
            for e in evidence:
                db.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?)",
                           (cid, e["id"], e["kind"], e["locator"], e["content"], e["raw"],
                            hashlib.sha256(e["raw"].encode()).hexdigest(), e["actor"], now))
            for type_, data in events:
                self._event(db, cid, type_, data)
            if usd:
                day = time.strftime("%Y-%m-%d", time.gmtime(now))
                db.execute("INSERT INTO spend(day,usd,calls) VALUES(?,?,1) ON CONFLICT(day) DO UPDATE SET"
                           " usd=usd+excluded.usd, calls=calls+1", (day, usd))

    def journal_size(self, cid) -> int:
        return self.db.execute("SELECT COUNT(*) FROM journal WHERE case_id=?", (cid,)).fetchone()[0]

    # -- evidence and events ------------------------------------------------
    def evidence(self, cid):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM evidence WHERE case_id=? ORDER BY CAST(SUBSTR(id,2) AS INTEGER)", (cid,))]

    def evidence_map(self, cid):
        return {e["id"]: e for e in self.evidence(cid)}

    def next_evidence(self, cid) -> int:
        return self.db.execute("SELECT COUNT(*) FROM evidence WHERE case_id=?", (cid,)).fetchone()[0] + 1

    def _event(self, db, cid, type_, payload) -> None:
        last = db.execute("SELECT hash FROM events WHERE case_id=? ORDER BY seq DESC LIMIT 1", (cid,)).fetchone()
        prev, ts, body = (last["hash"] if last else ""), time.time(), canonical(payload)
        db.execute("INSERT INTO events(case_id,ts,type,payload,prev,hash) VALUES(?,?,?,?,?,?)",
                   (cid, ts, type_, body, prev, chain_hash(prev, cid, ts, type_, body)))

    def add_event(self, cid, type_, payload) -> None:
        with self.tx() as db:
            self._event(db, cid, type_, payload)

    def events(self, cid):
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in self.db.execute(
            "SELECT * FROM events WHERE case_id=? ORDER BY seq", (cid,))]

    def verify_chain(self, cid) -> dict:
        prev, n = "", 0
        for r in self.db.execute("SELECT * FROM events WHERE case_id=? ORDER BY seq", (cid,)):
            if r["prev"] != prev or chain_hash(prev, cid, r["ts"], r["type"], r["payload"]) != r["hash"]:
                return {"ok": False, "events": n, "broken_at": r["seq"]}
            prev, n = r["hash"], n + 1
        for e in self.evidence(cid):
            if hashlib.sha256(e["raw"].encode()).hexdigest() != e["sha256"]:
                return {"ok": False, "events": n, "broken_at": e["id"]}
        return {"ok": True, "events": n, "head": prev}

    # -- misc ---------------------------------------------------------------
    def spent_today(self) -> float:
        day = time.strftime("%Y-%m-%d", time.gmtime())
        row = self.db.execute("SELECT usd FROM spend WHERE day=?", (day,)).fetchone()
        return row["usd"] if row else 0.0

    def case_usd(self, cid) -> float:
        return sum(json.loads(r["payload"])["usd"] for r in self.db.execute(
            "SELECT payload FROM events WHERE case_id=? AND type='model.replied'", (cid,)))

    def cache_get(self, url):
        row = self.db.execute("SELECT body, fetched FROM http_cache WHERE url=?", (url,)).fetchone()
        return (row["body"], row["fetched"]) if row else None

    def cache_put(self, url, body) -> None:
        self.db.execute("INSERT OR REPLACE INTO http_cache VALUES(?,?,?)", (url, body, time.time()))

    def kv_set(self, k, v) -> None:
        self.db.execute("INSERT OR REPLACE INTO kv VALUES(?,?)", (k, json.dumps(v)))

    def kv_get(self, k, default=None):
        row = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return json.loads(row["v"]) if row else default
