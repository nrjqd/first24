"""The case pipeline: intake -> investigate -> refute -> gate -> draft -> a person decides.

Phases are plain functions that call ctx.step(). A step that is already in the journal
returns its stored result, so the pipeline always starts from the top and fast-forwards
to the first thing that has not happened yet. There is no separate resume path to get wrong.
"""
from __future__ import annotations

import json
import threading
import time
import traceback

from . import agents, feeds, source, verify
from .config import Settings
from .llm import LLM, Misconfigured, Rejected, Transient
from .store import LeaseLost, Store

MAX_ATTEMPTS = 6


class OverBudget(RuntimeError):
    pass


class Ctx:
    def __init__(self, store: Store, case: dict, owner: str, llm: LLM | None, settings: Settings):
        self.store, self.case, self.cid, self.owner, self.llm, self.settings = store, case, case["id"], owner, llm, settings

    @staticmethod
    def result(payload, evidence=(), events=(), usd=0.0):
        return payload, evidence, events, usd

    def step(self, key, fn):
        done = self.store.journaled(self.cid, key)
        if done is not None:
            return done
        payload, evidence, events, usd = fn()
        self.store.commit_step(self.cid, key, self.owner, payload, evidence, events, usd)
        return payload

    def model_step(self, key, role, system, tools, messages):
        def go():
            self._check_budget()
            r = self.llm.call(system, tools, messages)
            return self.result(r, events=[("model.replied", {
                "role": role, "model": r["model"], "stop": r["stop_reason"], "usd": round(r["usd"], 5), **r["usage"]})], usd=r["usd"])
        return self.step(key, go)

    def _check_budget(self):
        if self.store.spent_today() >= self.settings.daily_usd:
            raise OverBudget("Today's AI budget is used up. The case continues tomorrow (UTC)")
        if self.store.case_usd(self.cid) >= self.settings.case_usd:
            raise agents.Stopped(f"This case reached its ${self.settings.case_usd:.2f} limit")

    def phase(self, name):
        self.store.update_case(self.cid, self.owner, phase=name, note=None)


def open_snapshot(settings: Settings, product: dict) -> source.Snapshot | None:
    src = product["source"]
    if not src:
        return None
    if src["kind"] == "sample":
        return source.Snapshot(settings.samples_dir / src["name"] / "source")
    path = settings.data_dir / "sources" / f"{product['id']}.zip"
    return source.Snapshot(path) if path.exists() else None


def intake(ctx: Ctx, feed: feeds.Feeds, product: dict) -> dict:
    """Freeze the facts the case rests on, so later feed updates cannot change its history."""
    def go():
        cve, comp = ctx.case["cve"], ctx.case["component"]
        entry = feed.kev()["by_cve"].get(cve)
        adv = feed.advisory(ctx.case["component"]["osv_id"])
        fixed = feeds.fixed_versions(adv, comp["purl"])
        kev_txt = ("CISA Known Exploited Vulnerabilities catalogue\n" + "\n".join(f"{k}: {entry[k]}" for k in (
            "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription", "requiredAction",
            "knownRansomwareCampaignUse") if entry.get(k))) if entry else f"{cve} is not in the CISA KEV catalogue"
        sev = [s["score"] for s in adv.get("severity", [])]
        rating = (adv.get("database_specific") or {}).get("severity")
        adv_txt = "\n".join(x for x in (
            f"{adv['id']}: {adv.get('summary', '')}", f"Aliases: {', '.join(adv.get('aliases', []))}",
            f"Severity rating: {rating}" if rating else "", f"Severity vector: {', '.join(sev)}" if sev else "",
            f"Fixed versions for this package: {', '.join(fixed)}" if fixed else "", "", (adv.get("details") or "")[:8000]) if x is not None)
        sbom_txt = f"Component: {comp['name']}\nVersion: {comp['version']}\npurl: {comp['purl']}\nProduct: {product['name']} {product['version']}"
        ev = [{"id": f"E{i}", "kind": k, "locator": loc, "raw": t, "content": t, "actor": "monitor"} for i, (k, loc, t) in enumerate((
            ("kev", f"CISA KEV, {cve}", kev_txt), ("advisory", f"OSV, {adv['id']}", adv_txt), ("sbom", f"SBOM, {comp['name']}", sbom_txt)), 1)]
        events = [("evidence.frozen", {"kev": bool(entry), "advisory": adv["id"], "fixed": fixed})]
        events += [("guard.injection_suspected", {"evidence": e["id"], "locator": e["locator"], "text": h})
                   for e in ev if (h := source.suspected_injection(e["raw"]))]
        return ctx.result({"kev": bool(entry), "kev_added": entry and entry["dateAdded"], "fixed": fixed}, ev, events)
    return ctx.step("intake", go)


def gate(inv: dict, ref: dict) -> dict:
    """Plain rules decide whether the two agents agree. No model has a say here."""
    a, b = (agents.verdict(x["answer"]["category"]) for x in (inv, ref))
    reasons = []
    if a != b:
        reasons.append(f"The investigator says {a.replace('_', ' ')}, the refuter says {b.replace('_', ' ')}")
    elif a == "uncertain":
        reasons.append("Both agents say the source code cannot settle it")
    for who, x in (("investigator", inv), ("refuter", ref)):
        if not x["verified"]:
            reasons.append(f"None of the {who}'s claims passed the source check")
    disputed = set(ref["answer"]["disputed_claims"])
    kept = [c for c in inv["verified"] if c["n"] not in disputed]
    if inv["verified"] and not kept:
        reasons.append("The refuter disputes every claim behind the conclusion")
    return {"recommendation": "human" if reasons else a, "category": inv["answer"]["category"], "reasons": reasons,
            "disputed": sorted(disputed), "kept": kept}


def run_case(store: Store, case: dict, owner: str, llm: LLM | None, feed: feeds.Feeds, settings: Settings) -> None:
    ctx = Ctx(store, case, owner, llm, settings)
    cid, product = case["id"], store.product(case["product_id"])
    try:
        ctx.phase("intake")
        intake(ctx, feed, product)
        if llm is None:
            raise Misconfigured("No AI model is configured")
        snap = open_snapshot(settings, product)
        outcome, decision = case["outcome"], (case["human"] or {}).get("decision") or {}
        if outcome is None:
            if decision:  # a person already decided after the agents got stuck
                outcome = {"recommendation": "human", "category": "uncertain", "kept": [], "disputed": [],
                           "reasons": ["The investigation did not finish"]}
            elif snap is None:
                outcome = {"recommendation": "human", "category": "uncertain", "kept": [], "disputed": [],
                           "reasons": ["No source code was provided, so nothing could be investigated"]}
            else:
                seeds = [e for e in store.evidence(cid) if e["id"] in verify.SEEDS]
                ctx.phase("investigate")
                inv = agents.run(ctx, "investigator", agents.INVESTIGATOR,
                                 agents.investigator_prompt(product, case["cve"], seeds), agents.Finding, snap)
                ctx.phase("refute")
                ref = agents.run(ctx, "refuter", agents.REFUTER,
                                 agents.refuter_prompt(product, case["cve"], seeds, inv), agents.Refutation, snap)
                outcome = {**gate(inv, ref), "investigator": inv, "refuter": ref}
            ctx.phase("gate")
            store.update_case(cid, owner, ("gate.decided", {k: outcome[k] for k in ("recommendation", "category", "reasons")}), outcome=outcome)
        wants_report = outcome["recommendation"] == "affected" or decision.get("action") == "report"
        if settings.draft and wants_report and case["report"] is None:
            ctx.phase("draft")
            claims = outcome["kept"] + [{**c, "n": 100 + c["n"]} for c in (outcome.get("refuter") or {}).get("verified", [])
                                        if agents.verdict(outcome["refuter"]["answer"]["category"]) == "affected"]
            rep = agents.run(ctx, "reporter", agents.REPORTER,
                             agents.reporter_prompt(product, case["cve"], store.evidence(cid), claims), agents.Report, field="sentences")
            store.update_case(cid, owner, ("draft.ready", {"sentences": len(rep["verified"]), "dropped": len(rep["rejected"])}),
                              report={"verified": rep["verified"], "rejected": rep["rejected"]})
        _release(store, cid, owner, state="waiting", phase="decision", note=None, attempts=0)
    except LeaseLost:
        return  # another worker took over; it has everything we committed
    except OverBudget as e:
        midnight = (int(time.time()) // 86400 + 1) * 86400
        _release(store, cid, owner, ("case.paused", {"why": str(e)}), state="queued", not_before=midnight, note=str(e))
    except Misconfigured as e:
        _release(store, cid, owner, ("case.paused", {"why": str(e)}), state="queued", not_before=time.time() + 120, note=str(e))
    except (Transient, feeds.FeedDown) as e:
        n = store.case(cid)["attempts"] + 1
        if n >= MAX_ATTEMPTS:
            _release(store, cid, owner, ("case.failed", {"why": str(e)}), state="waiting", phase="decision", attempts=n,
                     note=f"Gave up after {n} attempts: {e}. A person has to decide")
        else:
            wait = min(300, 5 * 2 ** n)
            _release(store, cid, owner, ("case.retry", {"why": str(e), "in_seconds": wait, "attempt": n}), state="queued",
                     attempts=n, not_before=time.time() + wait, note=f"{e}. Trying again")
    except (agents.Stopped, source.SourceError, Rejected) as e:
        _release(store, cid, owner, ("case.needs_human", {"why": str(e)}), state="waiting", phase="decision", note=str(e))
    except Exception as e:  # noqa: BLE001 - a bug must surface to a person, not loop forever
        traceback.print_exc()
        why = f"Internal error ({type(e).__name__}). A person has to decide"
        _release(store, cid, owner, ("case.failed", {"why": why}), state="waiting", phase="decision", note=why)


def _release(store, cid, owner, event=None, **fields):
    try:
        store.update_case(cid, owner, event, lease_owner=None, lease_until=0, **fields)
    except LeaseLost:
        pass


def fetch_github(settings: Settings, feed: feeds.Feeds, product: dict) -> None:
    src = product["source"]
    dest = settings.data_dir / "sources" / f"{product['id']}.zip"
    if dest.exists():
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = f"https://codeload.github.com/{src['repo']}/zip/{src['ref']}"
    part, size, cap = dest.with_suffix(".part"), 0, 60_000_000
    with feed.http.stream("GET", url) as r:
        if r.status_code != 200:
            raise source.SourceError(f"GitHub answered HTTP {r.status_code} for {src['repo']} at {src['ref']}")
        with part.open("wb") as f:
            for chunk in r.iter_bytes():
                size += len(chunk)
                if size > cap:
                    raise source.SourceError("The repository is larger than 60 MB zipped")
                f.write(chunk)
    part.replace(dest)


def scan(store: Store, feed: feeds.Feeds, settings: Settings, product: dict) -> None:
    """Match one product against the exploited list and open a case per new hit."""
    try:
        if (product["source"] or {}).get("kind") == "github":
            fetch_github(settings, feed, product)
        if product["source"]:
            open_snapshot(settings, product)  # fail now, with a clear message, rather than mid-case
        hits, info = feed.match(product["components"])
        used = store.live_cases(product["workspace"])
        for h in hits:
            state = "queued" if used < settings.cases_per_workspace else "held"
            if store.open_case(product, h["cve"], {**h["component"], "osv_id": h["osv_id"]}, state):
                used += 1
        note = f"{len(product['components'])} components checked against {info['kev_size']} exploited vulnerabilities (catalogue {info['kev_version']}{', cached copy' if info['kev_stale'] else ''})"
        store.scan_done(product["id"], "ok", note)
    except (feeds.FeedDown, source.SourceError, json.JSONDecodeError) as e:
        store.scan_done(product["id"], "error", str(e)[:300])
    except Exception as e:  # noqa: BLE001 - one bad product must not stop the monitor
        store.scan_done(product["id"], "error", f"Unexpected {type(e).__name__}")


class Heartbeat(threading.Thread):
    """Renews this worker's leases. If the process dies, renewal stops and the lease expires."""

    def __init__(self, store: Store, ttl: float, beat):
        super().__init__(daemon=True)
        self.store, self.ttl, self.beat = store, ttl, beat
        self.active: dict[str, str] = {}
        self.stop = threading.Event()

    def run(self):
        while not self.stop.wait(self.ttl / 4):
            self.beat()
            for cid, owner in list(self.active.items()):
                try:
                    self.store.renew(cid, owner, self.ttl)
                except LeaseLost:
                    self.active.pop(cid, None)
