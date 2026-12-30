"""CISA KEV and OSV clients. Neither needs a key.

Every response is cached. If a feed is down we fall back to the cached copy and say so,
because a stale answer that is labelled stale beats a monitor that silently stops.
"""
from __future__ import annotations

import json
import random
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV = "https://api.osv.dev/v1"


class FeedDown(RuntimeError):
    pass


class Feeds:
    def __init__(self, store, client: httpx.Client | None = None, retries: int = 3):
        self.store = store
        self.http = client or httpx.Client(timeout=30, headers={"User-Agent": "first24/1.0"}, follow_redirects=True)
        self.retries = retries

    def _request(self, method, url, **kw) -> str:
        last = None
        for attempt in range(self.retries):
            try:
                r = self.http.request(method, url, **kw)
                if r.status_code < 400:
                    return r.text
                last = f"HTTP {r.status_code}"
                if r.status_code not in (408, 429) and r.status_code < 500:
                    break
            except httpx.HTTPError as e:
                last = type(e).__name__
            if attempt + 1 < self.retries:
                time.sleep(min(8, 0.5 * 2 ** attempt) + random.random() / 4)
        raise FeedDown(f"{url.split('?')[0]}: {last}")

    def _cached(self, url, max_age):
        """Returns (parsed body, fetched_at, stale)."""
        hit = self.store.cache_get(url)
        if hit and time.time() - hit[1] < max_age:
            return json.loads(hit[0]), hit[1], False
        try:
            body = self._request("GET", url)
            parsed = json.loads(body)
        except (FeedDown, json.JSONDecodeError):
            if hit:
                return json.loads(hit[0]), hit[1], True
            raise
        self.store.cache_put(url, body)
        return parsed, time.time(), False

    def kev(self, max_age=1800) -> dict:
        data, fetched, stale = self._cached(KEV_URL, max_age)
        return {"version": data["catalogVersion"], "fetched": fetched, "stale": stale,
                "by_cve": {v["cveID"]: v for v in data["vulnerabilities"]}}

    def advisory(self, osv_id, max_age=86400) -> dict:
        return self._cached(f"{OSV}/vulns/{quote(osv_id, safe='')}", max_age)[0]

    def vulnerable_ids(self, purls: list[str]) -> dict[str, list[str]]:
        """OSV ids per versioned purl. OSV resolves the affected version ranges for us."""
        out: dict[str, list[str]] = {p: [] for p in purls}
        pending = [(p, None) for p in out]
        while pending:
            batch, pending = pending[:500], pending[500:]
            queries = [{"package": {"purl": p}, **({"page_token": t} if t else {})} for p, t in batch]
            res = json.loads(self._request("POST", f"{OSV}/querybatch", json={"queries": queries}))["results"]
            for (p, _), r in zip(batch, res, strict=True):
                out[p] += [v["id"] for v in r.get("vulns", [])]
                if r.get("next_page_token"):
                    pending.append((p, r["next_page_token"]))
        return out

    def match(self, components: list[dict]) -> tuple[list[dict], dict]:
        """Components whose version is affected by a CVE that CISA lists as exploited."""
        kev = self.kev()
        by_purl = {c["purl"]: c for c in components if c.get("purl")}
        ids = self.vulnerable_ids(list(by_purl)) if by_purl else {}
        unique = sorted({i for v in ids.values() for i in v})
        with ThreadPoolExecutor(8) as pool:
            docs = dict(zip(unique, pool.map(self.advisory, unique), strict=True))
        hits: dict[tuple[str, str], dict] = {}
        for purl, osv_ids in ids.items():
            for oid in osv_ids:
                d = docs[oid]
                if d.get("withdrawn"):
                    continue
                for cve in {d["id"], *d.get("aliases", []), *d.get("upstream", [])} & kev["by_cve"].keys():
                    hits.setdefault((purl, cve), {"component": by_purl[purl], "cve": cve, "osv_id": oid})
        return [hits[k] for k in sorted(hits)], {"kev_version": kev["version"], "kev_stale": kev["stale"],
                                                 "kev_size": len(kev["by_cve"]), "advisories": len(unique)}


def fixed_versions(advisory: dict, purl: str) -> list[str]:
    """Fixed versions OSV lists for this package only."""
    base = purl.split("@")[0]
    out = []
    for a in advisory.get("affected", []):
        if a.get("package", {}).get("purl", "").split("@")[0] != base:
            continue
        for r in a.get("ranges", []):
            if r.get("type") != "GIT":
                out += [e["fixed"] for e in r.get("events", []) if "fixed" in e]
    return list(dict.fromkeys(out))
