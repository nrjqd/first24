"""The benchmark harness: correct scoring, and no label ever reaches a model."""
import json
import sys
import zipfile

from fakes import FakeFeeds, ScriptedLLM, claim, use

from first24.config import ROOT

sys.path.insert(0, str(ROOT / "bench"))
import run as bench

E, N = "exploitable", "not_exploitable"


def test_metrics_by_hand():
    m = bench.metrics([(E, E), (E, N), (N, E), (N, N), (None, E)])
    assert (m["tp"], m["fp"], m["fn"], m["correct"]) == (1, 1, 2, 2)
    assert (m["precision"], m["recall"], m["f1"], m["accuracy"]) == (0.5, 0.333, 0.4, 0.4)
    assert bench.metrics([])["f1"] == 0


def test_labels_never_reach_the_model(store, settings, tmp_path, monkeypatch):
    z = tmp_path / "r.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("r-1/go.mod", "module example.org/app\n")
    monkeypatch.setattr(bench, "snapshot", lambda *a: z)
    row = {"task_id": "SECRET-TASK", "repo": "o/r", "commit_sha": "abc", "cve_id": "CVE-2021-44228", "ground_truth": N,
           "ground_truth_category": "SECRET-LABEL", "metadata": {"pr_url": "SECRET-PR"}}
    object.__setattr__(settings, "draft", False)
    ans = {"category": "code_not_present", "summary": "The package is not part of this repository.", "open_questions": [],
           "claims": [claim("The module file does not list it.", "E4", "module example.org/app")]}
    llm = ScriptedLLM({"investigator": [use(("read_file", {"path": "go.mod"})), use(("submit", ans))], "refuter": [use(("submit", {**ans, "disputed_claims": []}))]})
    out = bench.run([row], store, settings, FakeFeeds(), llm, None, threads=1)
    assert out["investigator_alone"]["correct"] == 1 and out["cases"][0]["result"] == "settled"
    sent = json.dumps(llm.seen)
    assert "SECRET" not in sent and "not_exploitable" not in sent and len(llm.seen) == 3
