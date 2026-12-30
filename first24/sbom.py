"""SBOM parsing: CycloneDX JSON, SPDX JSON and pinned requirements.txt."""
from __future__ import annotations

import json
import re

MAX_COMPONENTS = 3000
_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+_-]+)")


class BadSbom(ValueError):
    pass


def _component(name, version, purl):
    # Qualifiers such as ?type=jar are not part of the identity OSV matches on.
    return {"name": name, "version": version or "", "purl": re.split(r"[?#]", purl)[0] if purl else ""}


def _cyclonedx(doc):
    out, stack = [], list(doc.get("components") or [])
    while stack:
        c = stack.pop()
        if not isinstance(c, dict):
            raise BadSbom("CycloneDX components must be objects")
        stack += c.get("components") or []
        name = "/".join(x for x in (c.get("group"), c.get("name")) if x)
        out.append(_component(name, c.get("version"), c.get("purl")))
    return out


def _spdx(doc):
    out = []
    for p in doc.get("packages") or []:
        purl = next((r.get("referenceLocator") for r in p.get("externalRefs") or []
                     if r.get("referenceType") == "purl"), "")
        out.append(_component(p.get("name", ""), p.get("versionInfo"), purl))
    return out


def parse(text: str) -> list[dict]:
    text = text.lstrip("\ufeff").strip()
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as e:
            raise BadSbom("The SBOM is not valid JSON") from e
        if doc.get("bomFormat") == "CycloneDX":
            found = _cyclonedx(doc)
        elif "spdxVersion" in doc:
            found = _spdx(doc)
        else:
            raise BadSbom("Unknown JSON format. Use CycloneDX or SPDX JSON")
    else:
        found = [_component(m[1], m[2], f"pkg:pypi/{re.sub(r'[-_.]+', '-', m[1]).lower()}@{m[2]}")
                 for m in map(_PIN.match, text.splitlines()) if m]
        if not found:
            raise BadSbom("No components found. Use CycloneDX JSON, SPDX JSON or a pinned requirements.txt")
    unique = {c["purl"] or (c["name"], c["version"]): c for c in found}
    if not unique:
        raise BadSbom("The SBOM lists no components")
    if len(unique) > MAX_COMPONENTS:
        raise BadSbom(f"Too many components ({len(unique)}). The limit is {MAX_COMPONENTS}")
    # A purl without a version matches every advisory ever published, so it is not usable.
    usable = [c for c in unique.values() if re.search(r".@[^@/]+$", c["purl"])]
    if not usable:
        raise BadSbom("No component has a versioned package URL (purl), so nothing can be matched")
    return sorted(usable, key=lambda c: c["purl"])
