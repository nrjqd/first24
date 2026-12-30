"use strict";
const $ = (id) => document.getElementById(id);

/** Build an element. Text always goes in as text, never as HTML: much of it comes from strangers' code. */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== "list" && k !== "form") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(9).filter((x) => x != null && x !== false));
  return el;
}

let state = null, detail = null, tab = "early_warning", editing = null, skew = 0;
const seen = new Map();
const now = () => Date.now() / 1000 + skew;
const caseId = () => location.hash.slice(1);

async function api(path, opts = {}) {
  if (opts.json) opts = { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(opts.json) };
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) {
    const d = body.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => `${x.loc.at(-1)}: ${x.msg}`).join(". ") : `The server answered ${r.status}`);
  }
  return body;
}

let toastTimer;
function toast(msg) {
  $("toast").textContent = msg;
  $("toast").className = "on";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").className = ""), 6000);
}

/** Runs an action from a button, keeps it from being pressed twice, and shows any error. */
const act = (fn) => async (e) => {
  e.preventDefault();
  const b = e.submitter ?? e.currentTarget;
  b.disabled = true;
  try { await fn(e); await refresh(); } catch (err) { toast(err.message); } finally { b.disabled = false; }
};

/** Replace a section only when its data changed, so typing and scrolling survive polling. */
function section(id, data, build) {
  const key = JSON.stringify(data);
  const old = $(id);
  if (old && seen.get(id) === key) return old;
  const el = build();
  el.id = id;
  const top = old?.querySelector(".log")?.scrollTop;
  seen.set(id, key);
  if (old) old.replaceWith(el);
  if (top) el.querySelector(".log").scrollTop = top;
  return el;
}

const VERDICT = { affected: "Affected", not_affected: "Not affected", uncertain: "Cannot tell from the code" };
const CATEGORY = {
  false_positive: "wrong match", code_not_present: "the component is not there", code_not_reachable: "the vulnerable code is never reached",
  requires_configuration: "needs an option that is off here", requires_dependency: "needs a library that is not here",
  requires_environment: "needs a different environment", compiler_protected: "stopped by the build", runtime_protected: "stopped at run time",
  perimeter_protected: "stopped by access control", mitigating_control_protected: "stopped by another safeguard", uncertain: "", vulnerable: "the vulnerable code is reachable",
};
const verdict = (c) => (c === "vulnerable" ? "affected" : c === "uncertain" ? "uncertain" : "not_affected");
const PHASES = [["intake", "Collect facts"], ["investigate", "Investigate"], ["refute", "Refute"], ["gate", "Compare"], ["draft", "Draft"], ["decision", "You decide"]];

function span(sec) {
  const s = Math.abs(Math.round(sec)), d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d >= 3 ? `${d} days` : d ? `${d} d ${hh} h` : hh ? `${hh} h ${m} min` : `${m} min ${s % 60} s`;
}
const when = (t) => new Date(t * 1000).toLocaleString("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const clock = (t) => new Date(t * 1000).toLocaleTimeString("en-GB");
const localInput = (t) => new Date(t * 1000 - new Date(t * 1000).getTimezoneOffset() * 60000).toISOString().slice(0, 16);

// -- list ---------------------------------------------------------------------
function line(c) {
  if (c.state === "held") return "Waiting: live run limit reached";
  if (c.state === "queued") return c.note ?? "Waiting for a worker";
  if (c.state === "running") return `${(PHASES.find((p) => p[0] === c.phase) ?? [0, "Working"])[1]}, in progress`;
  if (c.decision === "dismiss") return "Closed: not affected";
  if (c.decision === "report") return "To be reported";
  if (c.recommendation === "human") return "Agents disagree. Your call";
  if (c.recommendation) return `${VERDICT[c.recommendation]}. Awaiting your decision`;
  return "Awaiting your decision";
}

function renderList() {
  const groups = state.products.map((p) => ({ p, cases: state.cases.filter((c) => c.product_id === p.id) }));
  const block = ({ p, cases }) => h("section", {},
    h("h2", {}, `${p.name} ${p.version}`),
    h("p", { className: p.scan_state === "error" ? "meta bad" : "meta" },
      p.workspace === "public" ? "Recorded run, shared" : p.scan_state === "copy" ? "Your copy of a recorded run"
        : ["queued", "scanning", "uploading"].includes(p.scan_state) ? "Checking components…" : p.scan_note),
    cases.length ? h("ul", {}, cases.map((c) => h("li", {}, h("a", { href: "#" + c.id, "aria-current": c.id === caseId() ? "page" : null },
      h("strong", {}, c.cve), h("span", {}, `${c.component.name.split("/").pop()} ${c.component.version}`), h("span", {}, line(c))))))
      : p.scan_state === "ok" && h("p", { className: "meta" }, "No exploited vulnerability matches this product."));
  const el = section("list-in", [state.products, state.cases.map((c) => [c.id, line(c)]), caseId()], () => h("div", { style: "display:grid;gap:1.5rem" },
    h("div", { className: "acts" }, h("button", { className: "main", onclick: openAdd }, "Add a product"),
      !state.products.some((p) => p.source?.kind === "sample" && p.workspace !== "public" && p.scan_state !== "copy") &&
        h("button", { onclick: act(addSample) }, "Run the sample product")),
    groups.map(block)));
  if (!el.isConnected) $("list").replaceChildren(el);
}

async function addSample() {
  await api("/api/products/sample", { method: "POST" });
  toast(state.ai.ready ? "Sample added. The first cases appear in a few seconds." : "Sample added. Agents start once an AI key is configured.");
}

function renderStatus() {
  const w = state.worker, ai = state.ai;
  $("status").textContent = (w.alive ? "Monitor running" : "Worker down, restarting") +
    (ai.ready ? `. ${ai.model}${ai.local ? " (local test model)" : ""}` : ". No AI key, so only recorded runs work");
}

// -- home ---------------------------------------------------------------------
function home() {
  const shared = state.cases.filter((c) => c.workspace === "public"), rec = shared.find((c) => c.recommendation === "affected") ?? shared[0];
  return section("home", [rec?.id, state.ai.ready], () => h("div", { className: "home", style: "display:grid;gap:2.2rem" },
    h("div", {}, h("h1", {}, "Someone exploits a flaw in your product. You have 24 hours to report it."),
      h("p", { className: "lead" }, "Since 11 September 2026 the EU Cyber Resilience Act requires manufacturers of connected products to send that first warning. First24 spots the flaw, checks your source code, and has the draft ready for you to approve."),
      h("div", { className: "row", style: "margin-top:1.3rem" },
        rec && h("button", { className: "main", onclick: () => (location.hash = rec.id) }, "See a recorded case"),
        h("button", { onclick: act(addSample) }, "Run the sample product"), h("button", { onclick: openAdd }, "Add your own"))),
    h("ol", { className: "how" }, [
      ["Watch", "Your component list is matched against CISA's list of exploited vulnerabilities, again and again."],
      ["Investigate", "An agent reads your source code to find out whether the flaw can really be reached."],
      ["Refute", "A second agent tries to prove the first one wrong. If they disagree, you decide."],
      ["Draft", "All three notifications are drafted. Every sentence links to its source, or it is removed."],
      ["Recover", "Work is saved after every step. Kill the worker mid-case and it picks up where it stopped."],
    ].map(([a, b]) => h("li", {}, h("b", {}, a), h("span", {}, b)))),
    h("p", { className: "hint" }, "First24 never files anything. You review, approve and submit on ENISA's platform yourself. This is not legal advice.")));
}

// -- case ---------------------------------------------------------------------
function tape(c) {
  const d = c.deadlines, closed = c.decision === "dismiss", replay = c.workspace === "public";
  return section("tape", [c.id, d, c.decision, Object.values(c.documents).map((x) => x.approval)], () => {
    const S = "http://www.w3.org/2000/svg", svg = document.createElementNS(S, "svg");
    svg.setAttribute("viewBox", "0 0 720 58"); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("aria-hidden", "true");
    const add = (t, a) => { const e = document.createElementNS(S, t); for (const k in a) e.setAttribute(k, a[k]); svg.append(e); return e; };
    add("rect", { x: 0, y: 0, width: 720, height: 58, fill: "#eef3f3" });
    if (!closed && !replay) add("rect", { x: 0, y: 0, width: 0, height: 58, fill: "#ffc21a", id: "elapsed" });
    for (let i = 0; i <= 72; i++) {
      const big = i % 24 === 0, mid = i % 6 === 0;
      add("line", { x1: i * 10, x2: i * 10, y1: 0, y2: big ? 58 : mid ? 30 : 15, stroke: "#0f3d47", "stroke-width": big ? 2.5 : 1.2, "vector-effect": "non-scaling-stroke" });
    }
    const label = (key, name, style, cls) => {
      const a = c.documents[key].approval;
      return h("div", { style, className: cls ?? "" }, h("b", {}, name), a?.current ? h("span", { className: "ok" }, "Approved") : replay ? "" : when(d[key]));
    };
    return h("section", { className: "tape", "aria-label": "Deadlines" },
      h("div", { className: "clock" }, h("b", { id: "left" }), h("span", { id: "left-for" })),
      svg, h("div", { className: "marks" }, label("early_warning", "Early warning, 24 h", "left:33.33%"), label("notification", "Notification, 72 h", "", "right")),
      h("p", { className: "hint" }, d.final_report ? `Final report due ${when(d.final_report)}, 14 days after the fix became available. ` : "The final report is due 14 days after a fix is available. ",
        d.provisional && !closed && !replay ? "The clock runs from detection until you record when you became aware." : ""));
  });
}

function tick() {
  if (!detail || !$("left")) return;
  const d = detail.deadlines, docs = detail.documents;
  const set = (a, b, late) => { $("left").textContent = a; $("left-for").textContent = b; $("left").className = late ? "late" : ""; };
  if (detail.workspace === "public") return set("Recorded run", "Open your own copy to start a live clock.");
  if (detail.decision === "dismiss") return set("No report needed", "You closed this case as not affected.");
  $("elapsed")?.setAttribute("width", Math.max(0, Math.min(720, ((now() - d.start) / 3600) * 10)));
  const next = ["early_warning", "notification", "final_report"].find((k) => d[k] && !docs[k].approval?.current);
  if (!next) return set("All drafts approved", "File them on ENISA's platform.");
  const left = d[next] - now(), name = docs[next].title.toLowerCase();
  set(span(left), left < 0 ? `late for the ${name}` : `left to send the ${name}`, left < 0);
}

function say(e) {
  const p = e.payload, who = p.role ? p.role[0].toUpperCase() + p.role.slice(1) : "";
  switch (e.type) {
    case "case.opened": return `Matched ${p.component}`;
    case "case.copied": return p.note;
    case "evidence.frozen": return `Saved the catalogue entry and advisory ${p.advisory}`;
    case "agent.started": return `${who} started (${p.model})`;
    case "model.replied": return `${who} finished a turn: ${(p.input + p.cache_read + p.cache_write).toLocaleString("en")} tokens in, ${p.output.toLocaleString("en")} out, $${p.usd.toFixed(4)}`;
    case "tool.called": return `${who}: ${p.tool.replace("_", " ")}, ${p.locator} (${p.evidence})`;
    case "tool.error": return `${who} made an invalid ${p.tool} call: ${p.error}`;
    case "guard.claims_returned": return `Source check sent ${p.failed} statement${p.failed > 1 ? "s" : ""} back to the ${p.role}: ${p.reasons[0]}`;
    case "guard.injection_suspected": return `Text that tries to steer the AI was found in ${p.locator}: “${p.text}”`;
    case "agent.finished": return `${who} finished: ${p.verified} statements verified, ${p.dropped} dropped`;
    case "gate.decided": return `Comparison: ${p.recommendation === "human" ? "a person must decide. " + p.reasons.join(". ") : VERDICT[p.recommendation].toLowerCase()}`;
    case "draft.ready": return `Draft ready: ${p.sentences} sourced sentences, ${p.dropped} dropped`;
    case "worker.killed": return `Worker process killed. ${p.steps_saved} finished steps are saved`;
    case "worker.recovered": return `A new worker took over and skipped ${p.steps_replayed} finished steps`;
    case "case.retry": return `${p.why}. Attempt ${p.attempt}, trying again in ${p.in_seconds} s`;
    case "case.paused": case "case.failed": case "case.needs_human": return p.why;
    case "human.decided": return `You decided: ${p.action === "report" ? "report" : "not affected"}. ${p.reason}`;
    case "human.edited": return `You edited ${p.fields.join(", ").replaceAll("_", " ")}`;
    case "human.fix_recorded": return `You recorded a fix, available ${when(p.available_at)}`;
    case "human.approved": return `You approved the ${p.stage.replace("_", " ")}`;
    default: return e.type;
  }
}
const LOOK = { "worker.killed": "crash", "worker.recovered": "rescue", "guard.injection_suspected": "guard", "guard.claims_returned": "guard" };

function head(c) {
  const o = c.outcome, comp = `${c.component.name.split("/").pop()} ${c.component.version}`;
  let lead;
  if (c.decision) lead = c.decision === "report" ? "You decided to report this. Complete and approve the drafts below." : "You decided this product is not affected.";
  else if (c.state === "running" || c.state === "queued" || c.state === "held") lead = "The agents are working on this case.";
  else if (!o) lead = "The agents could not finish. You decide.";
  else if (o.recommendation === "human") lead = o.reasons.join(". ") + ". You decide.";
  else lead = `Both agents conclude that ${c.product.name} is ${o.recommendation === "affected" ? "affected" : "not affected"}. You decide.`;
  return section("head", [c.id, c.state, c.phase, c.note, lead, state.ai.ready], () => h("section", { className: "head" },
    h("h1", {}, `${c.cve} in ${comp}`), h("p", { className: "lead" }, lead),
    c.note && h("p", { className: "warn", style: "margin-top:.6rem" }, c.note + "."),
    c.workspace === "public" && h("div", { className: "row" },
      h("button", { className: "main", onclick: act(async () => { location.hash = (await api(`/api/cases/${c.id}/copy`, { method: "POST" })).id; }) }, "Open my own copy"),
      h("span", { className: "hint" }, `A real run with ${c.models.join(", ")}, recorded ${when(c.events[0].ts)}. The agents' work is unedited.`))));
}

function progress(c) {
  if (!["queued", "running"].includes(c.state)) return null;
  const at = c.state === "running" ? PHASES.findIndex((p) => p[0] === c.phase) : -1;
  const last = c.events.at(-1), rec = c.events.findLast((e) => e.type.startsWith("worker."));
  const recent = rec && now() - rec.ts < 25 ? rec : null;
  // The live part changes every second. The button sits outside it, so a click or keyboard focus is never lost.
  const live = section("progress-live", [c.id, c.state, c.phase, last.seq, recent?.seq], () => h("div", {},
    h("ol", { className: "stages" }, PHASES.map(([k, n], i) => h("li", { className: i < at ? "done" : i === at ? "now" : "" }, n))),
    recent?.type === "worker.killed" ? h("p", { className: "down" }, say(recent) + ". Nothing is lost. A new worker takes over, usually within half a minute.")
      : recent ? h("p", { className: "back" }, say(recent) + ".") : h("p", { className: "live" }, say(last))));
  return section("progress", [c.id, c.state], () => h("section", { "aria-label": "Progress" }, live,
    c.state === "running" && h("div", { className: "row", style: "margin-top:.9rem" },
      h("button", { className: "kill", onclick: act(() => api("/api/worker/kill", { method: "POST" })) }, "Kill the worker"),
      h("span", { className: "hint" }, "Ends the process without warning, to test recovery."))));
}

/** Files show as name:line, with the full path on hover and in the evidence window. */
const cite = (c) => h("button", { className: "cite", title: c.where, onclick: () => showEvidence(c) }, /^\S+:\d+$/.test(c.where) ? c.where.split("/").pop() : c.where);

function side(title, a, disputed) {
  const v = verdict(a.answer.category), cat = CATEGORY[a.answer.category];
  return h("article", {}, h("h2", {}, title), h("p", { className: `says ${v}` }, VERDICT[v] + (cat ? `: ${cat}` : "")), h("p", {}, a.answer.summary),
    h("ul", { className: "claims" }, a.verified.map((x) => h("li", { className: disputed.includes(x.n) ? "struck" : "" },
      h("span", {}, x.text), " ", cite(x.cite), disputed.includes(x.n) && " Disputed by the refuter."))),
    a.answer.open_questions.length > 0 && h("details", { className: "dropped" }, h("summary", {}, "What the code cannot answer"), h("ul", { className: "claims" }, a.answer.open_questions.map((q) => h("li", {}, q)))),
    a.rejected.length > 0 && h("details", { className: "dropped" }, h("summary", {}, `${a.rejected.length} dropped: no valid source`),
      h("ul", { className: "claims" }, a.rejected.map((x) => h("li", {}, `${x.text} (${x.reason})`)))));
}

function sides(c) {
  const o = c.outcome;
  if (!o?.investigator) return null;
  return section("sides", [c.id, o], () => h("section", { className: "sides", "aria-label": "Findings" },
    side("Investigator", o.investigator, o.disputed), side("Refuter", o.refuter, [])));
}

function decide(c) {
  if (c.workspace === "public" || !["waiting", "closed"].includes(c.state)) return null;
  const d = c.human?.decision;
  return section("decide", [c.id, d, c.aware_at, c.outcome?.recommendation, editing === "decision"], () => {
    if (d && editing !== "decision") {
      return h("section", { className: "decide" }, h("h2", {}, d.action === "report" ? "Your decision: report" : "Your decision: not affected"),
        h("p", {}, d.reason), h("p", { className: "hint" }, d.action === "report" ? `Aware since ${when(c.aware_at)}. Decided ${when(d.at)}.` : `Decided ${when(d.at)}.`),
        h("div", { className: "row" }, h("button", { onclick: () => { editing = "decision"; render(); } }, "Change decision"),
          h("a", { href: `/api/cases/${c.id}/export/openvex` }, "Download the VEX statement for customers")));
    }
    const f = h("form", { className: "decide", onsubmit: act(async (e) => {
      const t = f.querySelector("[name=aware]").value;
      await api(`/api/cases/${c.id}/decision`, { json: { action: e.submitter.value, reason: f.querySelector("[name=reason]").value, aware_at: t ? Math.min(new Date(t).getTime() / 1000 + 59, now()) : null } });
      editing = null;
    }) },
      h("h2", {}, "Does this have to be reported?"),
      h("p", { className: "hint" }, "The duty starts when you have reliable evidence that the flaw in your product is being exploited. A catalogue listing shows it is exploited somewhere. Whether that applies to you is a decision only you can make."),
      h("div", { className: "two" },
        h("label", {}, "When did you become aware?", h("input", { type: "datetime-local", name: "aware", value: localInput(c.aware_at ?? c.detected_at), max: localInput(now()) }), h("small", {}, "This starts the legal clock.")),
        h("label", {}, "Reason for your decision", h("textarea", { name: "reason", required: true, minLength: 5, maxLength: 1000, value: d?.reason ?? "" }))),
      h("div", { className: "row" }, h("button", { className: "main", value: "report" }, "Report it"), h("button", { value: "dismiss" }, "Not affected, close"),
        d && h("button", { type: "button", onclick: () => { editing = null; render(); } }, "Cancel")));
    return f;
  });
}

function field(c, r) {
  const mine = c.workspace !== "public";
  if (editing === r.key) {
    const box = h("textarea", { name: "v", value: r.text, "aria-label": r.label, maxLength: 4000 });
    return h("form", { onsubmit: act(async () => { await api(`/api/cases/${c.id}/fields`, { json: { fields: { [r.key]: box.value } } }); editing = null; }) },
      box, h("div", { className: "row" }, h("button", { className: "main" }, "Save"), h("button", { type: "button", onclick: () => { editing = null; render(); } }, "Cancel")));
  }
  const edit = mine && r.editable && h("button", { className: "edit", "aria-label": `Edit ${r.label}`, onclick: () => { editing = r.key; render(); document.querySelector(".doc textarea")?.focus(); } }, r.text ? "Edit" : "Fill in");
  if (!r.origin) return h("div", {}, h("span", { className: r.need === "required" ? "empty" : "hint" }, r.need === "required" ? "Missing" : "Empty, optional"), edit);
  if (r.origin === "agent") return h("div", {}, r.sentences.map((s) => [s.text, " ", cite(s.cite), " "]), edit);
  return h("div", {}, h("span", { style: "white-space:pre-line" }, r.text), edit, r.origin === "human" && h("p", { className: "who" }, "Written by the manufacturer"));
}

function docs(c) {
  const any = c.outcome || c.decision;
  if (!any || c.decision === "dismiss" || (!c.decision && c.recommendation === "not_affected")) return null;
  if (c.state === "queued" || c.state === "running") return null;
  const d = c.documents[tab], mine = c.workspace !== "public";
  return section("docs", [c.id, tab, editing, c.documents, c.fix_at, c.decision, c.dropped_sentences], () => h("section", {},
    h("h2", {}, "Notification drafts"),
    h("div", { className: "tabs", role: "tablist" }, Object.values(c.documents).map((x) => h("button", { role: "tab", "aria-selected": String(x.stage === tab), onclick: () => { tab = x.stage; editing = null; render(); } },
      x.title + (x.approval?.current ? " (approved)" : "")))),
    h("div", { className: "doc", role: "tabpanel" },
      h("p", { className: "hint" }, `Due ${d.rule}. Field numbers follow ENISA's reporting form.`),
      h("dl", {}, d.rows.map((r) => h("div", { className: "field" }, h("dt", {}, r.label, h("small", {}, `Field ${r.nr}, ${r.need}`)), h("dd", {}, field(c, r))))),
      h("div", { className: "foot" },
        mine && tab === "final_report" && !c.fix_at && h("form", { className: "row", onsubmit: act(async (e) => api(`/api/cases/${c.id}/fix`, { json: { available_at: Math.min(new Date(e.target.at.value).getTime() / 1000, now()) } })) },
          h("label", {}, "When did the fix become available?", h("input", { type: "datetime-local", name: "at", required: true, max: localInput(now()) })), h("button", { style: "align-self:end" }, "Save date")),
        c.dropped_sentences.length > 0 && h("details", { className: "dropped" }, h("summary", {}, `${c.dropped_sentences.length} drafted sentences dropped: no valid source`), h("ul", { className: "claims" }, c.dropped_sentences.map((s) => h("li", {}, `${s.text} (${s.reason})`)))),
        d.missing.length > 0 && h("p", { className: "warn" }, `Still missing: ${d.missing.join(", ")}.`),
        d.approval && !d.approval.current && h("p", { className: "warn" }, "The text changed after you approved it. Approve it again."),
        d.approval?.current && h("p", { className: "ok" }, `Approved ${when(d.approval.at)}. Download it and file it on ENISA's platform.`),
        h("div", { className: "row" },
          mine && !d.approval?.current && h("button", { className: "main", disabled: d.missing.length > 0 || c.decision !== "report", onclick: act(() => api(`/api/cases/${c.id}/approve`, { json: { stage: tab, sha: d.sha } })) }, `Approve the ${d.title.toLowerCase()}`),
          h("a", { href: `/api/cases/${c.id}/export/${tab}` }, "Download as text"),
          mine && c.decision !== "report" && h("span", { className: "hint" }, "Decide above that this must be reported before you approve."))))));
}

function log(c) {
  return section("log", [c.id, c.events.at(-1).seq, c.chain.ok], () => h("section", {}, h("h2", {}, "Everything that happened"),
    h("p", { className: "hint", style: "margin:.3rem 0 .8rem" }, `${c.steps ? c.steps + " saved steps. " : ""}AI cost $${c.usd.toFixed(2)}. `,
      c.chain.ok ? "The record is chained and unaltered. " : h("span", { className: "warn" }, "The record was altered after it was written. "), h("a", { href: `/api/cases/${c.id}/export/audit` }, "Download the full record")),
    h("ol", { className: "log", tabIndex: 0, "aria-label": "Event log" }, c.events.map((e) => h("li", { className: LOOK[e.type] ?? "" }, h("time", {}, clock(e.ts)), h("span", {}, say(e)))))));
}

function showEvidence(c) {
  const e = detail.evidence.find((x) => x.id === c.evidence);
  const box = $("evidence"), pre = h("pre", { tabIndex: 0 });
  const words = c.quote.replace(/^\s*\d+\| ?/gm, "").trim().split(/\s+/).map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const m = e.content.match(new RegExp(words.join("(?:\\s|\\n\\d+\\|)+")));
  if (m) pre.append(e.content.slice(0, m.index), h("mark", {}, m[0]), e.content.slice(m.index + m[0].length));
  else pre.append(e.content);
  box.replaceChildren(h("div", { className: "in" }, h("h2", { id: "ev-title" }, c.where), h("p", { className: "hint" }, `Evidence ${e.id}, collected by the ${e.actor}. The marked text is what the statement quotes.`),
    pre, h("div", { className: "row" }, h("button", { className: "main", onclick: () => box.close() }, "Close"))));
  box.showModal();
  const mk = pre.querySelector("mark");
  if (mk) pre.scrollTop = mk.offsetTop - pre.offsetTop - 80;
}

function openAdd() {
  const box = $("add"), inp = (label, name, p = {}, hint) => h("label", {}, label, h("input", { name, ...p }), hint && h("small", {}, hint));
  const f = h("form", { className: "in", onsubmit: act(async () => {
    await api("/api/products", { method: "POST", body: new FormData(f) });
    box.close(); toast("Product added. First24 is checking its components.");
  }) },
    h("h2", { id: "add-title" }, "Add a product"),
    h("div", { className: "pair" }, inp("Product name", "name", { required: true, maxLength: 120 }), inp("Version", "version", { required: true, maxLength: 60 })),
    inp("Component list (SBOM)", "sbom_file", { type: "file", required: true, accept: ".json,.txt" }, "CycloneDX or SPDX as JSON, or a pinned requirements.txt."),
    inp("Source code from GitHub", "github", { type: "url", placeholder: "https://github.com/owner/repo/tree/v1.2.3" }, "Public repositories only."),
    inp("Or a source archive", "source_zip", { type: "file", accept: ".zip" }, "Zip, up to 20 MB. Parts of it are sent to the AI model. Do not upload code you may not share."),
    h("div", { className: "pair" }, inp("Manufacturer", "manufacturer", { maxLength: 300 }), inp("EU countries where it is sold", "member_states", { maxLength: 300 })),
    h("div", { className: "row" }, h("button", { className: "main" }, "Add product"), h("button", { type: "button", onclick: () => box.close() }, "Cancel")));
  box.replaceChildren(f);
  box.showModal();
}

// -- loop -----------------------------------------------------------------------
function render() {
  if (!state) return;
  renderStatus(); renderList();
  const parts = detail && detail.id === caseId()
    ? [head(detail), tape(detail), progress(detail), sides(detail), decide(detail), docs(detail), log(detail)].filter(Boolean)
    : caseId() ? [h("p", {}, "Loading…")] : [home()];
  const main = $("main");
  if (parts.length !== main.children.length || parts.some((p, i) => main.children[i] !== p)) main.replaceChildren(...parts);
  document.title = detail && caseId() ? `${detail.cve}, First24` : "First24";
  tick();
}

let busy = false;
async function refresh() {
  const id = caseId();
  const [s, d] = await Promise.all([api("/api/state"), id ? api("/api/cases/" + id).catch(() => null) : null]);
  if (id !== caseId()) return;
  if (id && !d) { location.hash = ""; toast("That case does not exist in this workspace."); return; }
  state = s; detail = d; skew = s.now - Date.now() / 1000;
  render();
}
async function poll() {
  if (!busy && !document.hidden) {
    busy = true;
    try { await refresh(); } catch { $("status").textContent = "Connection lost. Trying again"; } finally { busy = false; }
  }
  setTimeout(poll, detail && ["queued", "running"].includes(detail.state) ? 1000 : 3000);
}
addEventListener("hashchange", () => { detail = null; editing = null; tab = "early_warning"; render(); scrollTo(0, 0); refresh().then(() => $("main").focus({ preventScroll: true })).catch(() => {}); });
setInterval(tick, 1000);
poll();
