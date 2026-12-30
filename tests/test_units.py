import json
import zipfile

import httpx
import pytest

from first24 import feeds, report, sbom, source, verify
from first24.config import ROOT

SRC = ROOT / "samples/homehub/source"


def ev(raw, kind="file", locator="a.py:10-12"):
    return {"id": "E9", "raw": raw, "kind": kind, "locator": locator}


@pytest.mark.parametrize("text,quote,ok", [
    ("It logs the header.", "log.warn(agent)", True),
    ("It logs the header.", "11|   log.warn(agent)", True),   # copied with the line-number gutter
    ("It logs the header.", "log.warn( agent )", False),      # altered
    ("It logs the header.", "log.", False),                    # too short to prove anything
    ("Version 2.14.1 is used.", "log.warn(agent)", False),     # version is not in the evidence
    ("CVE-2021-44228 applies.", "log.warn(agent)", False),
])
def test_citation_rules(text, quote, ok):
    cite, why = verify.check(text, "E9", quote, {"E9": ev("def f():\n  log.warn(agent)\n  return")})
    assert bool(cite) is ok, why
    if ok:
        assert cite["where"] == "a.py:11"


def test_a_longer_version_does_not_support_a_shorter_one():
    e = {"E9": ev("uses version 2.14.10 today")}
    assert verify.check("It uses 2.14.1.", "E9", "uses version", e)[0] is None
    assert verify.check("It uses 2.14.10.", "E9", "uses version", e)[0]


def test_unknown_evidence():
    assert verify.check("x" * 10, "E1", "whatever", {})[1] == "E1 is not evidence in this case"


def test_search_hit_resolves_to_its_line():
    r = source.search(source.Snapshot(SRC), r"formatMsgNoLookups")
    cite, _ = verify.check("Only the developer file sets the flag.", "E9", "JAVA_TOOL_OPTIONS=-Dlog4j2.formatMsgNoLookups=true", {"E9": {**r, "id": "E9"}})
    assert cite["where"] == "deploy/dev.env:4"


def test_absence_is_citable():
    r = source.search(source.Snapshot(SRC), "ThreadContext", "gateway/**")
    assert r["raw"].startswith("0 matches for /ThreadContext/")
    assert verify.check("No code uses it.", "E9", "0 matches for /ThreadContext/", {"E9": {**r, "id": "E9"}})[0]


def test_tools_stay_inside_the_snapshot():
    snap = source.Snapshot(SRC)
    for p in ("../product.json", "/etc/passwd", "..\\product.json", "C:/Windows/win.ini"):
        with pytest.raises(source.ToolError):
            source.read_file(snap, p)


def test_slow_pattern_is_stopped(tmp_path):
    (tmp_path / "a.txt").write_text("a" * 5000 + "b")
    with pytest.raises(source.ToolError, match="too slow"):
        source.search(source.Snapshot(tmp_path), r"(a|aa)+$")


def test_dotfiles_are_reachable(tmp_path):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "ci.yml").write_text("on: push\n")
    snap = source.Snapshot(tmp_path)
    assert source.read_file(snap, ".github/ci.yml")["raw"].startswith("on: push")
    assert "1 files" in source.list_files(snap, ".github/**")["raw"]


def test_zip_is_read_in_place_and_limited(tmp_path):
    z = tmp_path / "s.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        f.writestr("repo-abc/src/a.py", "print(1)\n")
        f.writestr("repo-abc/../../evil.py", "x")
        f.writestr("repo-abc/bin.dat", b"\0\1\2")
    snap = source.Snapshot(z)
    assert "src/a.py" in snap.files and source.read_file(snap, "src/a.py")["raw"].startswith("print(1)")
    assert not (tmp_path.parent / "evil.py").exists()
    with pytest.raises(source.ToolError, match="binary"):
        source.read_file(snap, "bin.dat")
    with pytest.raises(source.SourceError):
        source.Snapshot(z, max_total=5)
    (tmp_path / "bad.zip").write_text("no")
    with pytest.raises(source.SourceError):
        source.Snapshot(tmp_path / "bad.zip")


def test_sbom_formats():
    cdx = (ROOT / "samples/homehub/sbom.cdx.json").read_text("utf-8")
    assert len(sbom.parse(cdx)) == 11
    nested = {"bomFormat": "CycloneDX", "components": [{"name": "a", "version": "1", "purl": "pkg:npm/a@1?x=y", "components": [{"name": "b", "version": "2", "purl": "pkg:npm/%40s/b@2"}]}]}
    assert [c["purl"] for c in sbom.parse(json.dumps(nested))] == ["pkg:npm/%40s/b@2", "pkg:npm/a@1"]
    spdx = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "a", "versionInfo": "1", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/a@1"}]}]}
    assert sbom.parse(json.dumps(spdx))[0]["purl"] == "pkg:npm/a@1"
    assert sbom.parse("Flask_Login[x]==0.6.3  # c\nrequests>=2\n")[0]["purl"] == "pkg:pypi/flask-login@0.6.3"


@pytest.mark.parametrize("bad", ["", "{", "{}", '{"bomFormat":"CycloneDX"}', "requests>=2",
                                 '{"bomFormat":"CycloneDX","components":["x"]}', '{"bomFormat":"CycloneDX","components":[{"name":"a","purl":"pkg:npm/a"}]}',
                                 '{"bomFormat":"CycloneDX","components":[{"name":"a","purl":"pkg:npm/@scope/a"}]}'])
def test_bad_sboms_are_refused(bad):
    with pytest.raises(sbom.BadSbom):
        sbom.parse(bad)


def feed(store, handler):
    return feeds.Feeds(store, httpx.Client(transport=httpx.MockTransport(handler)), retries=2)


def test_feed_falls_back_to_cache_and_says_so(store, monkeypatch):
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    up = True

    def h(req):
        return httpx.Response(200, json={"catalogVersion": "1", "vulnerabilities": [{"cveID": "CVE-1"}]}) if up else httpx.Response(503)
    f = feed(store, h)
    assert f.kev()["stale"] is False
    up = False
    assert f.kev(max_age=0)["stale"] is True
    store.db.execute("DELETE FROM http_cache")
    with pytest.raises(feeds.FeedDown):
        f.kev()


def test_match_follows_pages_and_skips_withdrawn(store):
    def h(req):
        p = req.url.path
        if "known_exploited" in p:
            return httpx.Response(200, json={"catalogVersion": "1", "vulnerabilities": [{"cveID": "CVE-2020-0001"}, {"cveID": "CVE-2020-0002"}]})
        if p.endswith("querybatch"):
            q = json.loads(req.content)["queries"][0]
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "B"}]} if q.get("page_token") else {"vulns": [{"id": "A"}], "next_page_token": "t"}]})
        return httpx.Response(200, json={"A": {"id": "A", "aliases": ["CVE-2020-0001"], "withdrawn": "2021"}, "B": {"id": "B", "aliases": ["CVE-2020-0002"]}}[p[-1]])
    hits, _ = feed(store, h).match([{"name": "a", "version": "1", "purl": "pkg:npm/a@1"}])
    assert [x["cve"] for x in hits] == ["CVE-2020-0002"]


def test_one_case_per_product_and_cve(store, case):
    c = store.case(case)
    assert store.open_case(store.product(c["product_id"]), c["cve"], c["component"]) is None


def test_deadlines():
    base = {"detected_at": 1000.0, "aware_at": None, "fix_at": None}
    d = report.deadlines(base)
    assert d["provisional"] and d["early_warning"] == 1000 + 86400 and d["final_report"] is None
    d = report.deadlines({**base, "aware_at": 5000.0, "fix_at": 9000.0})
    assert not d["provisional"] and d["notification"] == 5000 + 3 * 86400 and d["final_report"] == 9000 + 14 * 86400


def test_tampering_breaks_the_chain(store, case):
    store.add_event(case, "x", {"a": 1})
    assert store.verify_chain(case)["ok"]
    store.db.execute("UPDATE events SET payload='{\"a\":2}' WHERE type='x'")
    assert not store.verify_chain(case)["ok"]
