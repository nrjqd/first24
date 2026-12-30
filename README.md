# First24

**When someone exploits a flaw in your product, EU law gives you 24 hours to report it. First24 gets you there.**

Since 11 September 2026, Article 14 of the EU Cyber Resilience Act (CRA) requires manufacturers of connected products to report actively exploited vulnerabilities: an early warning within 24 hours, a notification within 72 hours, and a final report 14 days after a fix is available. The hard part of those 24 hours is one question: *does this vulnerability really affect our product?*

First24 watches your component list, sends an agent into your source code to answer that question, sends a second agent to prove the first one wrong, and drafts the notifications. A person decides and files. First24 never submits anything.

Built for the Zyrelyx Global AI Hackathon, December 2026.

- **Live site:** https://first24.onrender.com (a free host that sleeps when idle, so the first visit can take about a minute)
- **Demo video:** https://youtu.be/2sZdBBiOjiE

## What it does

1. **Watch.** Matches a CycloneDX, SPDX or `requirements.txt` component list against CISA's Known Exploited Vulnerabilities catalogue through OSV. Rescans every 30 minutes.
2. **Investigate.** An agent with three read-only tools (list, search, read) decides whether the flaw can be reached in your code.
3. **Refute.** A second agent sees only the conclusion and its evidence, then tries to disprove it with its own searches. Plain code compares the two. If they disagree, a person decides.
4. **Draft.** A third agent writes the narrative fields. Every sentence must quote evidence that exists, or it is removed. A person fills in what only the manufacturer knows, then approves the exact text.
5. **Recover.** Every step is committed before the next one starts. Kill the worker at any point and a new one continues from the last finished step. There is a button for it.

## Run it

You need Python 3.12 or newer. It was developed and tested on 3.14.

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # then add ANTHROPIC_API_KEY
uvicorn first24.app:app --port 8000
```

Open http://localhost:8000 and choose **Run the sample product**. Without a key, recorded runs still work and live runs wait.

With Docker: `docker build -t first24 . && docker run -p 8000:8000 -e ANTHROPIC_API_KEY first24`

## Test it

```bash
pip install -r requirements-dev.txt
pytest
```

The tests need no key and no network. They use a scripted model, found only in `tests/fakes.py`. The ones worth reading:

- `tests/test_crash.py` stops the pipeline before and after each of its 16 commits and checks that the result is identical every time. It also kills a real process during a model call.
- `tests/test_pipeline.py` covers disagreement, invented quotes, unsupported version numbers, malformed tool calls, refusals, rate limits, budgets and planted instructions.
- `tests/test_bench.py` checks the scoring by hand-worked numbers and proves that no benchmark label reaches a model.

## How well does it work?

<!-- BENCH -->
One run on 30 December 2026 with Claude Opus 5.6 at medium effort, for $3.84 in total (about $0.23 a case):

| | Cases | Result |
|---|---|---|
| Settled by both agents | 16 | 16 match the benchmark's answer |
| Sent to a person | 1 | The benchmark says exploitable. Both agents said the source cannot settle it |

If the unanswered case counts as wrong, accuracy is 16 of 17 (94%), precision 1.00, recall 0.83 and F1 0.91. Always answering "not exploitable" would get 11 of 17 (65%).

What this does not show:

- 17 cases, one run, and only the smaller repositories. One case more or less moves accuracy by six points.
- These are public CVEs in well-known projects, so the model may have met some of them in training.
- The refuter agreed with the investigator in all 17 cases. This run does not measure what the refuter adds.

Every case, with both agents' answers and its cost, is in [bench/results.json](bench/results.json).
<!-- /BENCH -->

`bench/run.py` scores the two agents on a subset of [VEX-Bench](https://github.com/steven1518/vex-bench) (Shi et al., 2026), a public set of real vulnerability assessments. The subset is every case from repositories under 100 MB: 17 of 75 cases, a rule fixed before any run. Scores on a subset are not comparable with published scores on the full set.

## How it is built

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design, the failure handling and the reasons behind both.

## Limits

- **Not legal advice.** A catalogue listing shows that a vulnerability is exploited somewhere. Whether you have reliable evidence that it concerns your product is a legal judgement, and First24 leaves it to you.
- The source check proves that a quote is real. It cannot prove that the quote supports the sentence. That is why there is a refuter and a person.
- Agents read source code. They do not run it, so they can miss behaviour that only appears at run time.
- A model call that is in flight when the worker dies is made again, so it can be paid for twice. Finished calls are not.
- Field names follow ENISA's reporting glossary as read on 30 December 2026. The platform has no public API, so filing is manual.
- Only components with a versioned package URL can be matched. Parts of the source you upload are sent to the model provider.

## Credits

Written in December 2026 with the help of Claude Code. The sample product, Meridian HomeHub, is fictional.

| What | Used for | Licence |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | list of exploited vulnerabilities | public domain (CC0) |
| [OSV.dev](https://osv.dev) | matching versions to advisories | open data, licence per source |
| [VEX-Bench](https://github.com/steven1518/vex-bench), Shi et al. | benchmark cases and the 12 category names | MIT |
| [Barlow](https://github.com/jpt/barlow) | typeface | SIL OFL 1.1 |
| Claude Opus 5.6, `anthropic` SDK | the three agents | commercial API, MIT |
| FastAPI, Uvicorn, HTTPX, Pydantic, regex | server and parsing | MIT, BSD, Apache 2.0 |

Earlier work in this area that we know of: [reachproof](https://github.com/SP-Invest-Pvt/reachproof) checks reachability with signatures and an optional model opinion, and [CRA Evidence](https://craevidence.com) offers CRA templates and KEV matching as a commercial service. First24 differs in letting agents investigate and argue from the source code, and in surviving a crash mid-case.

MIT licence.
