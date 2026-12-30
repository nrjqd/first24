"""Score the investigator and refuter on a subset of VEX-Bench (Shi et al., MIT licence).

    python bench/run.py path/to/vex_bench.jsonl [--limit N] [--budget USD]

Subset rule, fixed before any result was seen: every case whose repository GitHub reports as
smaller than 100 MB (12 repositories, 17 of the 75 cases). The agents receive the CVE id, its public
OSV advisory and the source snapshot. They never receive the label, the pull request or
the ground-truth category. Stop and restart freely: finished steps are not paid for twice.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx

from first24 import agents, engine
from first24.config import Settings
from first24.feeds import Feeds
from first24.llm import Claude
from first24.store import Store

REPOS = {"stretchr/testify", "gitleaks/gitleaks", "labstack/echo", "pallets/flask", "caddyserver/caddy", "helm/helm",
         "zeromicro/go-zero", "redisson/redisson", "fastapi/fastapi", "apache/dubbo", "juanfont/headscale", "mitmproxy/mitmproxy"}


def load(path: str) -> list[dict]:
    rows = [json.loads(x) for x in Path(path).read_text("utf-8").splitlines() if x.strip()]
    for r in rows:
        r["repo"] = re.search(r"github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?$", r["repo_url"])[1]
    return sorted((r for r in rows if r["repo"] in REPOS), key=lambda r: r["task_id"])


def snapshot(http: httpx.Client, repo: str, sha: str) -> Path:
    dest = ROOT / "bench" / "repos" / f"{repo.replace('/', '-')}-{sha[:12]}.zip"
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_suffix(".part")
        with http.stream("GET", f"https://codeload.github.com/{repo}/zip/{sha}") as r, part.open("wb") as f:
            r.raise_for_status()
            for chunk in r.iter_bytes():
                f.write(chunk)
        part.replace(dest)
    return dest


def advisory_id(feed: Feeds, cve: str) -> str:
    """Prefer the GitHub advisory: it names the package, which the CVE record often does not."""
    d = feed.advisory(cve)
    return next((a for a in d.get("aliases", []) if a.startswith("GHSA")), cve)


def enqueue(store: Store, settings: Settings, feed: Feeds, http, row: dict) -> str:
    """Only public inputs go in. The label stays in this file's scoring step."""
    done = store.kv_get("bench:" + row["task_id"])
    if done:
        return done
    unknown = {"name": "(not given, find it in the source)", "version": "(not given)", "purl": ""}
    pid = store.add_product("bench", row["repo"], row["commit_sha"][:12], [unknown], {"kind": "upload"}, ready=False)
    dest = settings.data_dir / "sources" / f"{pid}.zip"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.hardlink_to(snapshot(http, row["repo"], row["commit_sha"]))
    cid = store.open_case(store.product(pid), row["cve_id"], {**unknown, "osv_id": advisory_id(feed, row["cve_id"])})
    store.kv_set("bench:" + row["task_id"], cid)
    return cid


def binary(category: str | None) -> str | None:
    return None if category is None else "exploitable" if category == "vulnerable" else "not_exploitable"


def metrics(pairs: list[tuple[str | None, str]]) -> dict:
    """Same mapping as VEX-Bench: only 'vulnerable' counts as exploitable. No answer counts as wrong."""
    tp = sum(p == t == "exploitable" for p, t in pairs)
    fp = sum(p == "exploitable" != t for p, t in pairs)
    fn = sum(t == "exploitable" != p for p, t in pairs)
    right = sum(p == t for p, t in pairs)
    prec, rec = tp / (tp + fp) if tp + fp else 0.0, tp / (tp + fn) if tp + fn else 0.0
    return {"cases": len(pairs), "correct": right, "accuracy": round(right / len(pairs), 3) if pairs else 0.0, "precision": round(prec, 3),
            "recall": round(rec, 3), "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0, "tp": tp, "fp": fp, "fn": fn}


def score(store: Store, rows: list[dict], ids: dict[str, str]) -> dict:
    cases, alone, settled = [], [], []
    for r in rows:
        c = store.case(ids[r["task_id"]])
        o = c["outcome"] or {}
        inv, ref = ((o.get(k) or {}).get("answer", {}).get("category") for k in ("investigator", "refuter"))
        agreed = bool(o) and o["recommendation"] != "human"
        alone.append((binary(inv), r["ground_truth"]))
        if agreed:
            settled.append((binary(inv), r["ground_truth"]))
        cases.append({"task_id": r["task_id"], "truth": r["ground_truth"], "investigator": inv, "refuter": ref,
                      "result": "settled" if agreed else "sent to a person", "correct": binary(inv) == r["ground_truth"] if agreed else None,
                      "usd": round(store.case_usd(c["id"]), 3), "note": c["note"]})
    return {"investigator_alone": metrics(alone), "settled_by_both": metrics(settled), "sent_to_a_person": len(rows) - len(settled),
            "usd": round(sum(c["usd"] for c in cases), 2), "cases": cases}


def run(rows, store, settings, feed, llm, http, threads=3) -> dict:
    ids = {r["task_id"]: enqueue(store, settings, feed, http, r) for r in rows}
    hb = engine.Heartbeat(store, settings.lease_seconds, lambda: None)
    hb.start()

    def work(n):
        owner = f"bench-{n}"
        while c := store.claim(owner, settings.lease_seconds):
            hb.active[c["id"]] = owner
            engine.run_case(store, c, owner, llm, feed, settings)
            hb.active.pop(c["id"], None)
            c = store.case(c["id"])
            print(f"{c['cve']:<16} {c['state']:<8} {(c['outcome'] or {}).get('recommendation')}  ${store.case_usd(c['id']):.2f}  {c['note'] or ''}", flush=True)

    with ThreadPoolExecutor(threads) as pool:
        list(pool.map(work, range(threads)))
    hb.stop.set()
    return score(store, rows, ids)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tasks")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--budget", type=float, default=25.0, help="stop starting new model calls above this many USD today")
    a = ap.parse_args()
    settings = Settings(data_dir=ROOT / "data-bench", daily_usd=a.budget, case_usd=3, max_turns=40, draft=False)
    if not settings.llm_ready:
        raise SystemExit("No API key. Put ANTHROPIC_API_KEY in .env")
    store = Store(settings.db_path)
    feed, rows = Feeds(store), load(a.tasks)[:a.limit]
    llm = Claude(settings)
    out = run(rows, store, settings, feed, llm, feed.http)
    unfinished = [c["task_id"] for c in out["cases"] if c["investigator"] is None]
    out = {"benchmark": "VEX-Bench subset: repositories under 100 MB", "date": time.strftime("%Y-%m-%d"), "model": llm.model, "effort": settings.effort,
           "prompt_categories": len(agents.Category.__args__), "unfinished": unfinished, **out}
    name = "results.json" if not a.limit else f"results-first-{a.limit}.json"
    (ROOT / "bench" / name).write_text(json.dumps(out, indent=1), "utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "cases"}, indent=1))


if __name__ == "__main__":
    main()
