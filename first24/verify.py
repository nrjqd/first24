"""Deterministic checks between an agent and anything a human will read.

A statement passes only if (1) it cites evidence that exists in this case, (2) its quote
is really in that evidence and (3) every CVE, advisory id, version and date it mentions
also appears there. This proves the source is real. It does not prove the source supports
the sentence, which is what the refuter and the human are for.
"""
from __future__ import annotations

import re

SEEDS = ("E1", "E2", "E3")  # catalogue entry, advisory and SBOM component: always citable facts
_FACT = re.compile(r"CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|\b\d{4}-\d{2}-\d{2}\b|\b\d+(?:\.\d+)+(?:[-.]?(?:rc|beta|alpha|m)\d+)?\b", re.IGNORECASE)
_GUTTER = re.compile(r"^\s*\d+\| ?", re.MULTILINE)


def _squash(text):
    """Collapse whitespace, remembering where each kept character came from."""
    out, pos, space = [], [], True
    for i, ch in enumerate(text):
        if ch.isspace():
            if not space:
                out.append(" ")
                pos.append(i)
            space = True
        else:
            out.append(ch)
            pos.append(i)
            space = False
    return "".join(out).rstrip(), pos


def locate(quote: str, ev: dict) -> str | None:
    """Where the quote sits, as path:line for source code, or None if it is not there."""
    needle = _squash(_GUTTER.sub("", quote))[0]
    if len(needle) < 6:
        return None
    hay, pos = _squash(ev["raw"])
    at = hay.find(needle)
    if at < 0:
        return None
    row = ev["raw"].count("\n", 0, pos[at])
    if ev["kind"] == "file":
        path, _, span = ev["locator"].rpartition(":")
        return f"{path}:{int(span.split('-')[0]) + row}"
    if ev["kind"] == "search" and row:
        m = re.match(r"(.+?:\d+): ", ev["raw"].split("\n")[row])
        if m:
            return m[1]
    return ev["locator"]


def check(text: str, evidence_id: str, quote: str, evidence: dict[str, dict]) -> tuple[dict | None, str | None]:
    """Returns (citation, None) or (None, reason)."""
    ev = evidence.get(evidence_id)
    if ev is None:
        return None, f"{evidence_id} is not evidence in this case"
    where = locate(quote, ev)
    if where is None:
        return None, f"the quote is not in {evidence_id} (copy at least 6 characters exactly)"
    pool = "\n".join([ev["raw"], ev["locator"], *(evidence[s]["raw"] for s in SEEDS if s in evidence)]).lower()
    for fact in _FACT.findall(text):
        if not re.search(rf"(?<![\d.]){re.escape(fact.lower())}(?!\d|\.\d)", pool):
            return None, f"{fact} does not appear in {evidence_id}"
    return {"evidence": evidence_id, "where": where, "quote": quote.strip()[:400]}, None


def check_all(items: list[dict], evidence) -> tuple[list[dict], list[dict]]:
    """Split statements into verified ones (with a citation) and rejected ones (with a reason)."""
    good, bad = [], []
    for n, it in enumerate(items, 1):
        cite, why = check(it["text"], it["evidence_id"], it["quote"], evidence)
        base = {k: v for k, v in it.items() if k not in ("evidence_id", "quote")}
        if cite:
            good.append({**base, "n": n, "cite": cite})
        else:
            bad.append({**base, "n": n, "reason": why})
    return good, bad
