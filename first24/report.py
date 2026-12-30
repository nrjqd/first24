"""Deadlines, the three notification documents, and exports. No model calls here.

Field names, numbers and stages follow ENISA's Single Reporting Platform glossary, read on
2026-12-30. The glossary's table does not label its stage columns in text, so the stage of
each field is our reading of the column order. Check it against the platform before filing.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

HOUR = 3600
STAGES = {
    "early_warning": {"title": "Early warning", "rule": "24 hours after the manufacturer becomes aware"},
    "notification": {"title": "Vulnerability notification", "rule": "72 hours after the manufacturer becomes aware"},
    "final_report": {"title": "Final report", "rule": "14 days after a corrective or mitigating measure is available"},
}
R, O, N = "required", "optional", None
# number, key, label, (early warning, notification, final report), who provides it
FIELDS = [
    ("1", "type", "Notification type", (R, N, N), "system"),
    ("2", "title", "Title", (R, N, N), "agent"),
    ("3", "summary", "Summary", (R, N, N), "agent"),
    ("4", "manufacturer", "Manufacturer name", (R, N, N), "human"),
    ("5", "member_states", "Member States where the product is available", (R, N, N), "human"),
    ("6", "product_name", "Product name", (R, N, N), "system"),
    ("7", "product_version", "Product version", (R, N, N), "system"),
    ("8", "product_type", "Product type", (O, N, N), "human"),
    ("12", "component", "Component name", (O, N, N), "system"),
    ("16", "measures_taken", "Corrective or mitigating measures taken", (O, O, R), "human"),
    ("17", "user_measures", "Corrective or mitigating measures users can take", (O, O, R), "agent"),
    ("18", "attack_vector", "Attack vector", (N, O, N), "agent"),
    ("v19", "cve", "CVE ID", (O, N, N), "system"),
    ("v21", "general_information", "General information", (O, R, N), "agent"),
    ("v22", "fix_date", "Date when the measure became available", (O, O, R), "system"),
    ("v23", "security_update", "Details about the security update", (O, O, R), "agent"),
    ("v24", "severity", "Severity of the vulnerability", (O, O, R), "agent"),
    ("v25", "impact", "Impact of the vulnerability", (O, O, R), "agent"),
    ("v26", "aware", "Date and time you became aware", (R, N, N), "system"),
    ("v27", "malicious_actor", "Malicious actor", (O, O, O), "human"),
]
EDITABLE = {f[1] for f in FIELDS if f[4] != "system"}


def iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M UTC") if ts else None


def deadlines(case: dict) -> dict:
    """Until a person records when the manufacturer became aware, the clock runs from
    detection. That is the earliest possible start, so the countdown can only be too strict."""
    start = case["aware_at"] or case["detected_at"]
    return {"provisional": case["aware_at"] is None, "start": start,
            "early_warning": start + 24 * HOUR, "notification": start + 72 * HOUR,
            "final_report": case["fix_at"] + 14 * 24 * HOUR if case["fix_at"] else None}


def _system(product, case) -> dict:
    return {"type": "Actively exploited vulnerability", "product_name": product["name"], "product_version": product["version"],
            "component": f"{case['component']['name']} {case['component']['version']}", "cve": case["cve"],
            "fix_date": iso(case["fix_at"]), "aware": iso(case["aware_at"])}


def compose(product: dict, case: dict, stage: str) -> dict:
    """One document. Every value says where it came from: system, agent (with citations) or human."""
    idx = list(STAGES).index(stage)
    human = {**(product["meta"] or {}), **((case["human"] or {}).get("fields") or {})}
    sentences = (case["report"] or {}).get("verified") or []
    system = _system(product, case)
    rows, missing = [], []
    for nr, key, label, needs, who in FIELDS:
        need = needs[idx]
        if need is None:
            continue
        row = {"nr": nr, "key": key, "label": label, "need": need, "editable": key in EDITABLE}
        if key in EDITABLE and (human.get(key) or "").strip():
            row |= {"origin": "human", "text": human[key].strip()}
        elif who == "system" and system[key]:
            row |= {"origin": "system", "text": system[key]}
        elif who == "agent" and (own := [s for s in sentences if s["field"] == key]):
            row |= {"origin": "agent", "text": " ".join(s["text"] for s in own), "sentences": own}
        else:
            row |= {"origin": None, "text": ""}
            if need == R:
                missing.append(label)
        rows.append(row)
    body = [[r["nr"], r["text"]] for r in rows]
    return {"stage": stage, **STAGES[stage], "rows": rows, "missing": missing,
            "sha": hashlib.sha256(json.dumps(body, ensure_ascii=False).encode()).hexdigest()}


def documents(product, case) -> dict:
    approvals = (case["human"] or {}).get("approvals") or {}
    out = {}
    for stage in STAGES:
        d = compose(product, case, stage)
        a = approvals.get(stage)
        # An approval is for exact text. Any later edit voids it.
        d["approval"] = {**a, "current": a["sha"] == d["sha"]} if a else None
        out[stage] = d
    return out


def markdown(product, case, doc) -> str:
    due = deadlines(case)[doc["stage"]]
    ok = doc["approval"] and doc["approval"]["current"]
    lines = [f"# {doc['title']}: {case['cve']} in {product['name']} {product['version']}", "",
             f"Status: {'approved by a person on ' + iso(doc['approval']['at']) if ok else 'DRAFT, not approved'}  ",
             f"Due: {iso(due) or 'set once a fix is available'} ({doc['rule']})  ",
             "Prepared with First24. Not legal advice. File it yourself on the ENISA Single Reporting Platform.", ""]
    notes = []
    for r in doc["rows"]:
        lines.append(f"## {r['nr']}. {r['label']}")
        if r["origin"] == "agent":
            parts = []
            for s in r["sentences"]:
                notes.append(s["cite"])
                parts.append(f"{s['text']} [{len(notes)}]")
            lines.append(" ".join(parts))
        else:
            lines.append(r["text"] or f"_To be completed by the manufacturer ({r['need']})_")
        lines.append("")
    if notes:
        lines += ["## Sources", ""]
        lines += [f"{i}. {c['evidence']}, {c['where']}: \"{' '.join(c['quote'].split())}\"" for i, c in enumerate(notes, 1)]
    return "\n".join(lines) + "\n"


_JUSTIFICATION = {
    "false_positive": "component_not_present", "code_not_present": "component_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "requires_configuration": "vulnerable_code_cannot_be_controlled_by_adversary",
    "requires_dependency": "vulnerable_code_cannot_be_controlled_by_adversary",
    "requires_environment": "vulnerable_code_cannot_be_controlled_by_adversary",
}


def openvex(product, case) -> dict:
    """OpenVEX 0.2.0 statement for customers. Says 'under_investigation' until a person decides."""
    decision = (case["human"] or {}).get("decision")
    status = {None: "under_investigation", "report": "affected", "dismiss": "not_affected"}[decision and decision["action"]]
    st = {"vulnerability": {"name": case["cve"]}, "status": status,
          "products": [{"@id": f"urn:first24:{product['id']}", "subcomponents": [{"@id": case["component"]["purl"]}]}]}
    out = case["outcome"] or {}
    if status == "not_affected":
        st["justification"] = _JUSTIFICATION.get(out.get("category"), "inline_mitigations_already_exist")
        st["impact_statement"] = decision["reason"]
    if status == "affected":
        st["action_statement"] = (case["human"].get("fields") or {}).get("measures_taken") or "Remediation is being prepared."
    ts = datetime.fromtimestamp(decision["at"] if decision else case["created"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"urn:first24:{case['id']}", "author": (product["meta"] or {}).get("manufacturer") or "Unspecified manufacturer",
            "timestamp": ts, "version": 1, "statements": [st]}
