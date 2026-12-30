# Devpost submission text

**Name:** First24

**Tagline:** When someone exploits a flaw in your product, EU law gives you 24 hours. Two agents argue over your source code so you can report in time.

## Inspiration

Since 11 September 2026, the EU Cyber Resilience Act requires manufacturers of connected products sold in Europe to report an actively exploited vulnerability within 24 hours. Small device makers rarely have a security team on call. They do have the source code. The question that eats those 24 hours is always the same: does this flaw really affect us?

## What it does

First24 matches a product's component list against CISA's list of exploited vulnerabilities. For each match, an investigator agent reads the source code and decides whether the flaw can be reached. A refuter agent then tries to prove it wrong. If they disagree, the case goes to a person without a recommendation. If the product is affected, a third agent drafts the early warning, the 72-hour notification and the final report, following the fields of ENISA's reporting form.

Every sentence the agent drafts carries a quote that plain code has found in the evidence. Sentences without one are removed. A person makes the decision, approves the exact text and files it. First24 never files anything.

You can kill the worker in the middle of a case. A new one takes over and continues from the last finished step. On the live site this took 21 seconds.

## How we built it

Python, FastAPI, SQLite and a page without a framework. The agents run on Claude Opus 5.6 through the Anthropic SDK, in our own loop. Every model call and tool call is a journaled step, committed together with its evidence and cost. The program always starts from the top and skips what is already in the journal, so there is no separate recovery code to go wrong.

## Challenges

**Trusting a model's sources.** Asking for citations is not enough, because models can invent them. We check each quote, version, date and CVE id against stored evidence, without a model.

**Recovering exactly.** The API rejects a conversation whose history changed. A recovered case has to rebuild its messages byte for byte. A test crashes the pipeline before and after each of its 16 commits and compares the results.

**Knowing when not to answer.** A catalogue listing is not proof under the law. First24 shows what it found and leaves the legal decision to a person.

## Accomplishments

We scored First24 on 17 of the 75 cases in VEX-Bench, a public set of real vulnerability assessments. We picked every case from a repository under 100 MB, and fixed that rule before the first run. The agents settled 16 cases, and all 16 match the benchmark. They sent the last one to a person, because the source code could not settle it. The whole run cost $3.84.

This is one run on a small sample of public CVEs, so treat it as a first sign and not as proof. The refuter agreed with the investigator every time, so this run does not show what the refuter adds. The repository has every answer.

## What we learned

Recovery became simple once every side effect had a name. The same journal then gave us the audit record and the cost of each case for free.

## What's next

EUVD identifiers, severe-incident reports, and private repositories. ENISA's platform has no public API yet. If it gets one, filing will still need a person's approval.

## Built with

python, fastapi, sqlite, claude, anthropic, javascript, docker

## Try it

- Live site: https://first24.onrender.com. No account is needed. The free host sleeps when idle, so the first visit can take about a minute.
- **See a recorded case** shows a real run at no cost. **Run the sample product** starts a live run, which takes about 90 seconds. Press **Kill the worker** while it runs to test recovery.
- Live runs share a small daily budget. When it is used up, recorded cases still work. A restart of the free host clears your own cases.
- Architecture, error handling, setup and tests: README.md and docs/ARCHITECTURE.md in the repository.

## Third-party material

CISA KEV (CC0), OSV.dev, VEX-Bench by Shi et al. (MIT), Barlow typeface (OFL 1.1), and the open-source packages listed in the README. Written in December 2026 with the help of Claude Code. The sample product is fictional, and the video narration is a synthetic voice.
