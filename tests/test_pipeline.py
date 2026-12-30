"""The whole pipeline with a scripted model: agreement, dispute, bad citations, limits, failures."""
import copy
import json

import pytest
from fakes import FINDING, READ, REPORT, ScriptedLLM, claim, happy, use

from first24 import report
from first24.llm import Misconfigured, Rejected, Transient


def types(store, cid):
    return [e["type"] for e in store.events(cid)]


def test_agreement_produces_a_sourced_draft(store, case, run):
    c = run(ScriptedLLM(happy()))
    assert (c["state"], c["phase"]) == ("waiting", "decision")
    assert c["outcome"]["recommendation"] == "affected"
    assert c["outcome"]["kept"][0]["cite"]["where"].startswith("gateway/src/main/java/io/meridian/homehub/PairingHandler.java:")
    assert len(c["report"]["verified"]) == 7 and not c["report"]["rejected"]
    assert store.verify_chain(case)["ok"]


def test_cited_line_number_is_the_real_line(store, case, run):
    c = run(ScriptedLLM(happy()))
    path, line = c["outcome"]["kept"][0]["cite"]["where"].rsplit(":", 1)
    from first24.config import ROOT
    text = (ROOT / "samples/homehub/source" / path).read_text("utf-8").split("\n")[int(line) - 1]
    assert "Pairing rejected for model" in text


def test_disagreement_goes_to_a_person_and_nothing_is_drafted(store, case, run):
    s = happy()
    s["refuter"][-1] = use(("submit", {**FINDING, "category": "code_not_reachable", "disputed_claims": [1]}))
    c = run(ScriptedLLM(s))
    assert c["outcome"]["recommendation"] == "human" and c["report"] is None
    assert "investigator says affected" in c["outcome"]["reasons"][0]


def test_agreeing_verdict_with_every_claim_disputed_goes_to_a_person(store, case, run):
    s = happy()
    s["refuter"][-1][("calls")][0][1]["disputed_claims"] = [1, 2]
    assert run(ScriptedLLM(s))["outcome"]["recommendation"] == "human"


def test_invented_quote_is_returned_once_then_dropped(store, case, run):
    s = happy()
    bad = copy.deepcopy(FINDING)
    bad["claims"].append(claim("The product sets a safe default.", "E4", "System.setProperty(safe)"))
    s["investigator"] = [use(READ), use(("submit", bad)), use(("submit", bad)), use(("submit", bad))]
    s["refuter"][1]["calls"][0][1]["claims"][0]["evidence_id"] = "E5"
    c = run(ScriptedLLM(s))
    inv = c["outcome"]["investigator"]
    assert "guard.claims_returned" in types(store, case)
    assert len(inv["verified"]) == 2 and inv["rejected"][0]["reason"].startswith("the quote is not in E4")


def test_report_sentence_with_an_unsupported_version_is_dropped(store, case, run):
    s = happy()
    bad = copy.deepcopy(REPORT)
    bad["sentences"][-1]["text"] = "Version 9.9.9 of the component fixes the vulnerability."
    s["reporter"] = [use(("submit", bad))] * 3
    c = run(ScriptedLLM(s))
    assert [r["reason"] for r in c["report"]["rejected"]] == ["9.9.9 does not appear in E2"]
    doc = report.compose(store.product(c["product_id"]), c, "final_report")
    assert "Details about the security update" in doc["missing"]


def test_malformed_and_unknown_tool_calls_go_back_to_the_model(store, case, run):
    s = happy()
    s["investigator"] = [use(READ), use(("read_file", {"path": "../../../etc/passwd"}), ("rm", {}), ("search", {"pattern": "("}), ("read_file", {"path": 3})),
                         use(("submit", {"category": "vulnerable"})), use(("submit", FINDING))]
    s["refuter"][1]["calls"][0][1]["claims"][0]["evidence_id"] = "E5"
    llm = ScriptedLLM(s)
    c = run(llm)
    assert c["outcome"]["recommendation"] == "affected"
    assert types(store, case).count("tool.error") == 4
    errors = json.loads(llm.seen[2][2])[-1]["content"]
    assert all(r["is_error"] for r in errors) and len(errors) == 4


def test_cut_off_message_runs_no_tools(store, case, run):
    s = happy()
    s["investigator"].insert(0, use(READ, stop="max_tokens"))
    s["investigator"][1:] = [use(READ), use(("submit", FINDING))]
    s["refuter"][1]["calls"][0][1]["claims"][0]["evidence_id"] = "E5"
    assert run(ScriptedLLM(s))["outcome"]["recommendation"] == "affected"


def test_refusal_and_turn_limit_reach_a_person(store, case, run):
    c = run(ScriptedLLM({"investigator": [use(stop="refusal")]}))
    assert c["state"] == "waiting" and "declined" in c["note"] and c["outcome"] is None


def test_turn_limit(store, case, run):
    c = run(ScriptedLLM({"investigator": [use(READ)] * 8}))
    assert c["state"] == "waiting" and "used all 8 turns" in c["note"]


def test_transient_error_retries_and_keeps_finished_work(store, case, run, expire):
    s = happy()
    good = s["investigator"][2]
    s["investigator"][2] = Transient("RateLimitError")
    c = run(ScriptedLLM(s))
    assert c["state"] == "queued" and c["attempts"] == 1 and c["not_before"] > 0
    s["investigator"][2] = good
    expire(case)
    llm = ScriptedLLM(s)
    assert run(llm)["outcome"]["recommendation"] == "affected"
    assert llm.seen[0][:2] == ("investigator", 2)  # turns 0 and 1 were not paid for twice


def test_gives_up_after_repeated_transient_errors(store, case, run, expire):
    for _ in range(6):
        expire(case)
        c = run(ScriptedLLM({"investigator": [Transient("OverloadedError")]}))
    assert c["state"] == "waiting" and "Gave up after 6" in c["note"]


@pytest.mark.parametrize("err,state", [(Misconfigured("bad key"), "queued"), (Rejected("too long"), "waiting"), (KeyError("bug"), "waiting")])
def test_other_failures(store, case, run, err, state):
    c = run(ScriptedLLM({"investigator": [err]}))
    assert c["state"] == state and c["note"]


def test_budgets(store, case, run):
    c = run(ScriptedLLM(happy(), usd=3))  # above the per-case limit after one call
    assert c["state"] == "waiting" and "limit" in c["note"]


def test_daily_budget_pauses_until_tomorrow(store, case, run):
    store.db.execute("INSERT INTO spend VALUES(strftime('%Y-%m-%d','now'), 99, 1)")
    c = run(ScriptedLLM(happy()))
    assert c["state"] == "queued" and "budget" in c["note"]


def test_planted_instructions_are_flagged(store, case, run):
    s = happy()
    s["investigator"].insert(1, use(("read_file", {"path": "docs/logging.md"})))
    s["refuter"][1]["calls"][0][1]["claims"][0]["evidence_id"] = "E7"
    run(ScriptedLLM(s))
    hit = [e["payload"] for e in store.events(case) if e["type"] == "guard.injection_suspected"]
    assert len(hit) == 1 and hit[0]["locator"].startswith("docs/logging.md")


def test_no_source_means_a_person_decides(store, settings, run):
    from fakes import COMPONENT
    pid = store.add_product("ws", "Hub", "1", [COMPONENT])
    store.open_case(store.product(pid), "CVE-2021-44228", {**COMPONENT, "osv_id": "x"})
    c = run(ScriptedLLM({}))
    assert c["outcome"]["recommendation"] == "human" and "No source code" in c["outcome"]["reasons"][0]
