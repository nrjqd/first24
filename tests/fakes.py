"""Scripted stand-ins for the model and the feeds. Test-only: never imported by the app."""
import json

SAMPLE_KEV = {"catalogVersion": "test", "vulnerabilities": [{
    "cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Apache Log4j2 RCE",
    "dateAdded": "2021-12-10", "shortDescription": "JNDI features allow remote code execution.", "requiredAction": "Update.",
    "knownRansomwareCampaignUse": "Known"}]}
ADVISORY = {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"], "summary": "Remote code injection in Log4j",
            "details": "Log4j versions prior to 2.16.0 are subject to remote code execution via the ldap JNDI parser.",
            "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]}]}
PURL = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
COMPONENT = {"name": "org.apache.logging.log4j/log4j-core", "version": "2.14.1", "purl": PURL}


class FakeFeeds:
    def kev(self, max_age=0):
        return {"version": "test", "stale": False, "by_cve": {v["cveID"]: v for v in SAMPLE_KEV["vulnerabilities"]}}

    def advisory(self, osv_id, max_age=0):
        return ADVISORY

    def match(self, components):
        return ([{"component": COMPONENT, "cve": "CVE-2021-44228", "osv_id": ADVISORY["id"]}],
                {"kev_version": "test", "kev_stale": False, "kev_size": 1, "advisories": 1})


def use(*calls, stop="tool_use"):
    return {"stop": stop, "calls": list(calls)}


def claim(text, eid, quote, **kw):
    return {"text": text, "evidence_id": eid, "quote": quote, **kw}


READ = ("read_file", {"path": "gateway/src/main/java/io/meridian/homehub/PairingHandler.java"})
SEARCH = ("search", {"pattern": "formatMsgNoLookups"})
FINDING = {"category": "vulnerable", "summary": "The pairing handler logs an attacker-controlled header with log4j-core 2.14.1.",
           "claims": [claim("The pairing handler logs the User-Agent header.", "E4", 'log.warn("Pairing rejected for model {}'),
                      claim("The product declares log4j-core 2.14.1.", "E3", "Version: 2.14.1")], "open_questions": []}
REPORT = {"sentences": [claim(t, e, q, field=f) for f, t, e, q in (
    ("title", "Remote code execution in Log4j used by the hub gateway", "E2", "Remote code injection in Log4j"),
    ("summary", "The gateway contains a Log4j version with a known remote code execution flaw.", "E3", "Version: 2.14.1"),
    ("general_information", "Log4j evaluates JNDI lookups in log messages.", "E2", "via the ldap JNDI parser"),
    ("severity", "The advisory rates the vulnerability as critical.", "E2", "Severity rating: CRITICAL"),
    ("impact", "An attacker could run code on the hub.", "E1", "remote code execution"),
    ("user_measures", "Users should install the update once it is available.", "E1", "requiredAction: Update."),
    ("security_update", "Version 2.15.0 of the component fixes the vulnerability.", "E2", "Fixed versions for this package: 2.15.0"))]}


def happy():
    """Script per role. Evidence ids: E1-E3 seeds, E4 investigator read, E5 investigator search, E6 refuter read."""
    ref = {**FINDING, "disputed_claims": [], "claims": [claim("The handler runs before authentication.", "E6", "Runs before authentication")]}
    return {"investigator": [use(READ), use(SEARCH), use(("submit", FINDING))],
            "refuter": [use(READ), use(("submit", ref))], "reporter": [use(("submit", REPORT))]}


class ScriptedLLM:
    """Replies by role and turn, so it gives the right answer even after a restart."""

    def __init__(self, script, model="scripted-test-model", usd=0.01, hook=None):
        self.script, self.model, self.usd, self.hook, self.seen = script, model, usd, hook, []

    def call(self, system, tools, messages):
        role = "investigator" if "You investigate" in system else "refuter" if "opposing reviewer" in system else "reporter"
        turn = sum(m["role"] == "assistant" for m in messages)
        self.seen.append((role, turn, json.dumps(messages, sort_keys=True)))
        if self.hook:
            self.hook(role, turn)
        s = self.script[role][turn]
        if isinstance(s, Exception):
            raise s
        return {"content": [{"type": "tool_use", "id": f"t_{role}_{turn}_{i}", "name": n, "input": a} for i, (n, a) in enumerate(s["calls"])],
                "stop_reason": s["stop"], "model": self.model, "usd": self.usd, "request_id": None,
                "usage": {"input": 10, "output": 5, "cache_read": 0, "cache_write": 0}}
