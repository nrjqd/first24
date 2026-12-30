"""The HTTP layer: ownership, validation, the human's decisions and approvals, exports."""
import io
import json
import time
import zipfile

import pytest
from fakes import COMPONENT, FakeFeeds, ScriptedLLM, happy
from fastapi.testclient import TestClient

from first24 import app as web
from first24 import engine
from first24.config import ROOT
from first24.store import Store

SBOM = (ROOT / "samples/homehub/sbom.cdx.json").read_bytes()


@pytest.fixture
def api(monkeypatch, settings):
    st = Store(settings.db_path)
    monkeypatch.setattr(web, "settings", settings)
    monkeypatch.setattr(web, "store", st)
    return TestClient(web.app)  # no "with": the worker process is not started


def finished(api, ws=None, script=None):
    ws = ws or (api.get("/api/state") and api.cookies["f24"])
    pid = web.store.add_product(ws, "Hub", "3.2.0", [COMPONENT], {"kind": "sample", "name": "homehub"}, {"manufacturer": "Acme", "member_states": "Germany"})
    web.store.scan_done(pid, "ok", "")
    cid = web.store.open_case(web.store.product(pid), "CVE-2021-44228", {**COMPONENT, "osv_id": "x"})
    engine.run_case(web.store, web.store.claim("w", 60), "w", ScriptedLLM(script or happy()), FakeFeeds(), web.settings)
    return cid


def test_full_human_path(api):
    cid = finished(api)
    c = api.get(f"/api/cases/{cid}").json()
    assert c["deadlines"]["provisional"] and c["recommendation"] == "affected"
    ew = c["documents"]["early_warning"]
    assert ew["missing"] == ["Date and time you became aware"]
    assert api.post(f"/api/cases/{cid}/approve", json={"stage": "early_warning", "sha": ew["sha"]}).status_code == 409  # not decided yet

    aware = time.time() - 3600
    assert api.post(f"/api/cases/{cid}/decision", json={"action": "report", "reason": "Reachable before login", "aware_at": aware}).status_code == 200
    c = api.get(f"/api/cases/{cid}").json()
    assert abs(c["deadlines"]["early_warning"] - (aware + 86400)) < 1
    ew = c["documents"]["early_warning"]
    assert not ew["missing"]
    assert api.post(f"/api/cases/{cid}/approve", json={"stage": "early_warning", "sha": "stale"}).status_code == 409
    assert api.post(f"/api/cases/{cid}/approve", json={"stage": "early_warning", "sha": ew["sha"]}).status_code == 200
    assert "approved by a person" in api.get(f"/api/cases/{cid}/export/early_warning").text

    api.post(f"/api/cases/{cid}/fields", json={"fields": {"summary": "Rewritten by a person."}})
    ew = api.get(f"/api/cases/{cid}").json()["documents"]["early_warning"]
    assert ew["approval"]["current"] is False  # the approval was for the old text
    assert "DRAFT, not approved" in api.get(f"/api/cases/{cid}/export/early_warning").text

    fin = api.get(f"/api/cases/{cid}").json()["documents"]["final_report"]
    assert "Date when the measure became available" in fin["missing"]
    assert api.post(f"/api/cases/{cid}/fix", json={"available_at": time.time() + 9999}).status_code == 422
    assert api.post(f"/api/cases/{cid}/fix", json={"available_at": time.time()}).status_code == 200
    vex = api.get(f"/api/cases/{cid}/export/openvex").json()
    assert vex["statements"][0]["status"] == "affected"
    assert api.get(f"/api/cases/{cid}/export/audit").json()["chain"]["ok"]


def test_every_exported_agent_sentence_has_a_source(api):
    cid = finished(api)
    md = api.get(f"/api/cases/{cid}/export/notification").text
    assert "[1]" in md and "## Sources" in md and "Not legal advice" in md


def test_dismissing_closes_the_case(api):
    cid = finished(api)
    api.post(f"/api/cases/{cid}/decision", json={"action": "dismiss", "reason": "Not shipped"})
    c = api.get(f"/api/cases/{cid}").json()
    assert c["state"] == "closed"
    st = api.get(f"/api/cases/{cid}/export/openvex").json()["statements"][0]
    assert st["status"] == "not_affected" and st["impact_statement"] == "Not shipped" and st["justification"]


def test_a_person_can_override_the_agents_and_get_a_draft(api):
    s = happy()
    s["refuter"][-1]["calls"][0][1]["category"] = "code_not_reachable"
    cid = finished(api, script=s)
    assert api.get(f"/api/cases/{cid}").json()["recommendation"] == "human"
    api.post(f"/api/cases/{cid}/decision", json={"action": "report", "reason": "We saw it in our logs"})
    assert web.store.case(cid)["state"] == "queued"
    engine.run_case(web.store, web.store.claim("w", 60), "w", ScriptedLLM(happy()), FakeFeeds(), web.settings)
    c = web.store.case(cid)
    assert c["report"]["verified"] and c["human"]["decision"]["action"] == "report"


def test_other_visitors_see_and_change_nothing(api):
    cid = finished(api)
    other = TestClient(web.app)
    assert other.get(f"/api/cases/{cid}").status_code == 404
    assert other.get(f"/api/cases/{cid}/export/audit").status_code == 404
    assert other.post(f"/api/cases/{cid}/decision", json={"action": "dismiss", "reason": "hello"}).status_code == 404
    assert other.get("/api/state").json()["cases"] == []


def test_recordings_are_read_only_but_can_be_copied(api):
    cid = finished(api, ws="public")
    assert api.post(f"/api/cases/{cid}/decision", json={"action": "dismiss", "reason": "hello"}).status_code == 403
    mine = api.post(f"/api/cases/{cid}/copy").json()["id"]
    assert api.post(f"/api/cases/{cid}/copy").json()["id"] == mine
    c = api.get(f"/api/cases/{mine}").json()
    assert c["chain"]["ok"] and c["recorded"] == 1 and time.time() - c["detected_at"] < 5
    assert api.post(f"/api/cases/{mine}/decision", json={"action": "report", "reason": "Reachable"}).status_code == 200
    assert web.store.case(mine)["state"] == "waiting"  # no AI cost for copies


@pytest.mark.parametrize("data,files,code", [
    ({"name": "A", "version": "1"}, {"sbom_file": ("s.json", b"{")}, 422),
    ({"name": "", "version": "1"}, {"sbom_file": ("s.json", SBOM)}, 422),
    ({"name": "A", "version": "1", "github": "https://evil.example/a/b"}, {"sbom_file": ("s.json", SBOM)}, 422),
    ({"name": "A", "version": "1", "github": "https://github.com/a/../b"}, {"sbom_file": ("s.json", SBOM)}, 422),
    ({"name": "A", "version": "1"}, {"sbom_file": ("s.json", SBOM), "source_zip": ("a.zip", b"nope")}, 422),
    ({"name": "A", "version": "1", "github": "https://github.com/o/r/tree/v1.2"}, {"sbom_file": ("s.json", SBOM)}, 200),
])
def test_upload_validation(api, data, files, code):
    r = api.post("/api/products", data=data, files=files)
    assert r.status_code == code, r.text
    assert len(api.get("/api/state").json()["products"]) == (code == 200)


def test_zip_upload(api):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("r/a.py", "x = 1\n")
    r = api.post("/api/products", data={"name": "A", "version": "1"}, files={"sbom_file": ("s.json", SBOM), "source_zip": ("a.zip", b.getvalue())})
    p = web.store.product(r.json()["id"])
    assert p["scan_state"] == "queued" and engine.open_snapshot(web.settings, p).files == ["a.py"]


def test_case_limit_holds_extra_cases(api, settings):
    api.get("/api/state")
    ws = api.cookies["f24"]
    pid = web.store.add_product(ws, "Hub", "1", [COMPONENT])
    object.__setattr__(web.settings, "cases_per_workspace", 0)
    engine.scan(web.store, FakeFeeds(), web.settings, web.store.product(pid))
    assert [c["state"] for c in web.store.cases(ws)] == ["held"]


def test_seed_round_trip(api, settings, tmp_path, monkeypatch):
    from first24 import seed
    cid = finished(api)
    object.__setattr__(web.settings, "seed_dir", tmp_path / "seed")
    out = seed.export(web.store, web.settings, [cid])
    assert "human." not in json.dumps(json.load(open(out, encoding="utf-8")))
    st = Store(tmp_path / "other.db")
    assert seed.load_all(st, web.settings) == 1 and seed.load_all(st, web.settings) == 0
    c = st.cases("public")[0]
    assert st.verify_chain(c["id"])["ok"] and c["outcome"]["recommendation"] == "affected"


def test_kill_needs_a_running_case_of_your_own(api):
    assert api.post("/api/worker/kill").status_code == 409


def test_static_paths(api):
    assert api.get("/").status_code == 200
    for p in ("/..%2f.env", "/fonts/..%2f..%2f.env", "/config.py"):
        assert api.get(p).status_code == 404
