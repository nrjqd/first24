# Architecture

```mermaid
flowchart TB
  S[Component list] --> M[Monitor]
  K[(CISA KEV)] --> M
  O[(OSV)] --> M
  M -->|one case per product and CVE| I[Investigator agent]
  C[(Source code, read-only)] --> I
  C --> R
  I -->|claims with quotes| V1{Source check}
  V1 -->|verified claims only| R[Refuter agent]
  R --> V2{Source check}
  V2 --> G{Compare, plain code}
  G -->|agree: affected| D[Reporter agent]
  G -->|disagree or unsure| H((Person))
  G -->|agree: not affected| H
  D --> V3{Source check}
  V3 --> H
  H -->|approves exact text| E[Notification, VEX, audit record]
  J[(SQLite journal)] -.- I & R & D
```

Two processes. The **web** process serves the page and the API, and supervises the worker. The **worker** scans products and runs up to three cases at once. They share one SQLite database and nothing else, so either can die alone.

## Durable execution

Each side effect is a named step, such as `refuter.3.model`. `Ctx.step(key, fn)` returns the stored result if the step is in the journal. Otherwise it runs `fn` and commits the result, the evidence it produced, its events and its cost in **one transaction**.

The pipeline has no resume code. It always starts at the top, and finished steps return at once. The message history sent to the model is rebuilt from the journal and is identical to the original, which the API requires for conversations that contain thinking blocks.

A worker holds a 12-second lease on its case and renews it every 3 seconds. If it dies, the lease runs out and another worker claims the case. Every write checks the lease inside its transaction, so a worker that was only slow cannot overwrite its successor.

What is not guaranteed: a model call in flight during a crash is made again. The tools only read, so repeating them is safe.

## Agents

All three share one loop in `first24/agents.py` and end by calling a `submit` tool, whose input is validated against a Pydantic model.

| | Sees | Tools | Returns |
|---|---|---|---|
| Investigator | catalogue entry, advisory, component | list, search, read | category, claims with quotes, open questions |
| Refuter | the same, plus the category and the verified claims, but not the reasoning | list, search, read | its own category, claims, and which claims it disputes |
| Reporter | verified claims and their evidence | none | one sentence per item, each with a quote |

We host the loop ourselves, on the Messages API, because crash recovery, per-step cost control and the source check all sit inside it.

## Source check

`first24/verify.py`, no model involved. A statement passes if its evidence exists in the case, its quote is in that evidence, and every CVE, advisory id, version and date it mentions is there too. Failed statements go back to the agent once, then they are dropped and shown as dropped. A search with zero matches is evidence too, so absence can be cited.

## Failure handling

| What goes wrong | What happens |
|---|---|
| Worker killed, power lost | Lease expires, another worker continues from the last commit |
| Rate limit, overload, network | The SDK retries, then the case waits 10 to 160 s between attempts. After 6 attempts a person takes over |
| KEV or OSV down | Cached copy, labelled as cached |
| Model declines, or cannot finish in 24 turns | Case goes to a person with the reason. A server-side fallback model is tried first for declines |
| Message cut off, malformed or unknown tool call | Nothing runs. The error goes back to the model |
| Invented quote or version | Returned once, then dropped |
| Agents disagree | No draft. A person decides |
| Text in the code addresses the AI | Prompts treat all content as data, the tools cannot change anything, and suspicious text is flagged in the log |
| Slow regular expression | Stopped after 3 s |
| Hostile zip | Read in place, never unpacked. Size and file limits |
| Daily budget reached | Cases pause until the next day (UTC) |
| Text edited after approval | The approval is void, because it is bound to a hash of the text |
| Record altered later | Events are hash-chained and evidence is hashed. The page shows a warning |

## Model settings

Claude Opus 5.6 with adaptive thinking at medium effort, streaming, prompt caching and the API's server-side refusal fallback. Cost is computed from the usage in each response and stored with the step.

## Scaling

One SQLite file is enough for one organisation, because a case writes a few dozen rows. To grow, move the same tables to Postgres and run more workers. The lease query is the only place where workers meet. Snapshots under 64 MB are cached in memory, and larger ones are read from the archive on demand.

## Privacy

Visitors are separated by an unguessable cookie. There are no accounts, so do not use the public demo for confidential code. Uploaded source stays on the server's disk, and the parts an agent reads are sent to the model provider.
