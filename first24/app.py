"""HTTP API and static page. Starts the worker as a child process and restarts it if it dies."""
from __future__ import annotations

import json
import re
import secrets
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager

from fastapi import Cookie, Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import report, sbom, seed, source
from .config import ROOT, Settings
from .store import Store

settings = Settings()
store = Store(settings.db_path)
RESTART_AFTER = 3.0
KILL_EVERY = 20.0
MAX_ZIP = 20_000_000


class Supervisor(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.proc: subprocess.Popen | None = None
        self.halt = threading.Event()
        self.killed_at = 0.0
        self.lock = threading.Lock()

    def run(self):
        while not self.halt.is_set():
            self.proc = subprocess.Popen([sys.executable, "-m", "first24.worker", "--child"], cwd=ROOT, stdin=subprocess.PIPE)
            while self.proc.poll() is None and not self.halt.wait(0.2):
                pass
            if not self.halt.is_set():
                store.kv_set("worker_down", {"at": time.time()})
                self.halt.wait(RESTART_AFTER)

    def kill(self) -> bool:
        with self.lock:
            if not self.proc or self.proc.poll() is not None or time.time() - self.killed_at < KILL_EVERY:
                return False
            self.killed_at = time.time()
            self.proc.kill()  # SIGKILL / TerminateProcess: no cleanup code runs in the worker
            return True

    def close(self):
        self.halt.set()
        if self.proc and self.proc.poll() is None:
            self.proc.kill()


supervisor = Supervisor()


@asynccontextmanager
async def lifespan(_):
    seed.load_all(store, settings)
    supervisor.start()
    yield
    supervisor.close()


app = FastAPI(title="First24", lifespan=lifespan, docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")


@app.middleware("http")
async def headers(request, call_next):
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith("/api/docs"):
        r.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    return r


def workspace(request: Request, response: Response, f24: str | None = Cookie(None)) -> str:
    """An unguessable cookie separates visitors. There are no accounts."""
    if not f24 or not re.fullmatch(r"[A-Za-z0-9_-]{32,64}", f24):
        f24 = secrets.token_urlsafe(24)
    response.set_cookie("f24", f24, max_age=30 * 86400, httponly=True, samesite="strict",
                        secure=request.headers.get("x-forwarded-proto") == "https")
    return f24


def get_case(cid: str, ws: str, write=False) -> dict:
    case = store.case(cid)
    if case is None or case["workspace"] not in (ws, "public"):
        raise HTTPException(404, "No such case")
    if write and case["workspace"] == "public":
        raise HTTPException(403, "This is a shared recording. Open your own copy to work on it")
    return case


def summary(case: dict) -> dict:
    keep = ("id", "product_id", "cve", "component", "state", "phase", "note", "recorded", "workspace", "detected_at", "aware_at", "fix_at", "not_before")
    out = case["outcome"] or {}
    return {**{k: case[k] for k in keep}, "deadlines": report.deadlines(case), "recommendation": out.get("recommendation"),
            "category": out.get("category"), "decision": ((case["human"] or {}).get("decision") or {}).get("action")}


@app.get("/healthz")
def healthz():
    beat = store.kv_get("worker") or {"at": 0}
    return {"ok": True, "worker_alive": time.time() - beat["at"] < settings.lease_seconds}


@app.get("/api/state")
def state(ws: str = Depends(workspace)):
    alive = bool(supervisor.proc and supervisor.proc.poll() is None)
    products = [{k: p[k] for k in ("id", "name", "version", "workspace", "source", "scan_state", "scan_note", "scanned_at", "meta")}
                | {"components": len(p["components"])} for p in store.products(ws)]
    return {"now": time.time(), "products": products, "cases": [summary(c) for c in store.cases(ws)],
            "worker": {"alive": alive, **(store.kv_get("worker") or {})},
            "ai": {"ready": settings.llm_ready, "model": settings.model, "local": bool(settings.dev_base_url),
                   "budget_left": round(max(0, settings.daily_usd - store.spent_today()), 2)},
            "limits": {"cases": settings.cases_per_workspace, "used": store.live_cases(ws)}}


@app.get("/api/cases/{cid}")
def detail(cid: str, ws: str = Depends(workspace)):
    case = get_case(cid, ws)
    product = store.product(case["product_id"])
    events = store.events(cid)
    models = sorted({e["payload"]["model"] for e in events if e["type"] == "model.replied"})
    return {**summary(case), "now": time.time(), "product": {k: product[k] for k in ("id", "name", "version", "source", "meta")},
            "outcome": case["outcome"], "human": case["human"], "documents": report.documents(product, case),
            "dropped_sentences": (case["report"] or {}).get("rejected", []),
            "evidence": [{k: e[k] for k in ("id", "kind", "locator", "actor", "sha256")} | {"content": e["content"][:20000]} for e in store.evidence(cid)],
            "events": [{k: e[k] for k in ("seq", "ts", "type", "payload")} for e in events], "models": models,
            "usd": round(store.case_usd(cid), 4), "steps": store.journal_size(cid), "chain": store.verify_chain(cid)}


# -- adding products --------------------------------------------------------
def _meta(manufacturer: str, member_states: str, product_type: str) -> dict:
    return {k: v.strip()[:300] for k, v in (("manufacturer", manufacturer), ("member_states", member_states), ("product_type", product_type)) if v.strip()}


@app.post("/api/products")
def add_product(ws: str = Depends(workspace), name: str = Form(min_length=1, max_length=120), version: str = Form(min_length=1, max_length=60),
                sbom_file: UploadFile = File(), source_zip: UploadFile | None = File(None), github: str = Form("", max_length=300),
                manufacturer: str = Form(""), member_states: str = Form(""), product_type: str = Form("")):
    if len(store.products(ws)) > 25:
        raise HTTPException(429, "This workspace has reached its product limit")
    raw = sbom_file.file.read(5_000_001)
    if len(raw) > 5_000_000:
        raise HTTPException(413, "The SBOM is larger than 5 MB")
    try:
        components = sbom.parse(raw.decode("utf-8", "replace"))
    except (sbom.BadSbom, AttributeError, TypeError) as e:
        raise HTTPException(422, str(e) if isinstance(e, sbom.BadSbom) else "The SBOM has an unexpected structure") from e
    src, blob = None, None
    if source_zip is not None and source_zip.filename:
        blob = source_zip.file.read(MAX_ZIP + 1)
        if len(blob) > MAX_ZIP:
            raise HTTPException(413, "The source archive is larger than 20 MB")
        src = {"kind": "upload"}
    elif github.strip():
        m = re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?:/(?:tree|commit)/([\w./-]+?))?/?", github.strip())
        if not m or ".." in github:
            raise HTTPException(422, "Use a public address such as https://github.com/owner/repo or .../tree/v1.2.3")
        src = {"kind": "github", "repo": m[1], "ref": m[2] or "HEAD"}
    pid = store.add_product(ws, name.strip(), version.strip(), components, src, _meta(manufacturer, member_states, product_type), ready=blob is None)
    if blob is not None:
        path = settings.data_dir / "sources" / f"{pid}.zip"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
        try:
            source.Snapshot(path)
        except (source.SourceError, RuntimeError, NotImplementedError) as e:
            path.unlink(missing_ok=True)
            store.delete_product(pid)
            raise HTTPException(422, str(e)) from e
        store.db.execute("UPDATE products SET scan_state='queued' WHERE id=?", (pid,))
    return {"id": pid}


@app.post("/api/products/sample")
def add_sample(ws: str = Depends(workspace)):
    if any(p["source"] and p["source"]["kind"] == "sample" and p["workspace"] == ws and p["scan_state"] != "copy" for p in store.products(ws)):
        raise HTTPException(409, "The sample product is already in your workspace")
    root = settings.samples_dir / "homehub"
    info = json.loads((root / "product.json").read_text("utf-8"))
    components = sbom.parse((root / "sbom.cdx.json").read_text("utf-8"))
    return {"id": store.add_product(ws, info["name"], info["version"], components, {"kind": "sample", "name": "homehub"}, info["meta"])}


@app.get("/api/sample/sbom.cdx.json")
def sample_sbom():
    return FileResponse(settings.samples_dir / "homehub" / "sbom.cdx.json", filename="homehub.cdx.json")


# -- the human's part -------------------------------------------------------
class Decision(BaseModel):
    action: str = Field(pattern="^(report|dismiss)$")
    reason: str = Field(min_length=5, max_length=1000)
    aware_at: float | None = None


class Fields(BaseModel):
    fields: dict[str, str]


class Fix(BaseModel):
    available_at: float


class Approve(BaseModel):
    stage: str = Field(pattern="^(early_warning|notification|final_report)$")
    sha: str


def _human(case) -> dict:
    return case["human"] or {}


@app.post("/api/cases/{cid}/decision")
def decide(cid: str, d: Decision, ws: str = Depends(workspace)):
    case = get_case(cid, ws, write=True)
    if case["state"] not in ("waiting", "closed"):
        raise HTTPException(409, "The agents are still working on this case")
    now = time.time()
    aware = d.aware_at or case["aware_at"] or case["detected_at"]
    if d.action == "report" and not (now - 3650 * 86400 < aware <= now + 60):
        raise HTTPException(422, "The time you became aware must be in the past")
    human = {**_human(case), "decision": {"action": d.action, "reason": d.reason.strip(), "at": now}}
    needs_draft = d.action == "report" and case["report"] is None and not case["recorded"]
    fields = {"state": "queued", "not_before": 0, "attempts": 0} if needs_draft else {"state": "waiting" if d.action == "report" else "closed"}
    store.update_case(cid, None, ("human.decided", {"action": d.action, "reason": d.reason.strip(), "aware_at": aware if d.action == "report" else None}),
                      human=human, aware_at=aware if d.action == "report" else case["aware_at"], phase="review", note=None, **fields)
    return {"ok": True}


@app.post("/api/cases/{cid}/fields")
def edit(cid: str, f: Fields, ws: str = Depends(workspace)):
    case = get_case(cid, ws, write=True)
    bad = f.fields.keys() - report.EDITABLE
    if bad:
        raise HTTPException(422, f"Not editable: {', '.join(sorted(bad))}")
    human = _human(case)
    human["fields"] = {**human.get("fields", {}), **{k: v.strip()[:4000] for k, v in f.fields.items()}}
    store.update_case(cid, None, ("human.edited", {"fields": sorted(f.fields)}), human=human)
    return {"ok": True}


@app.post("/api/cases/{cid}/fix")
def fix(cid: str, f: Fix, ws: str = Depends(workspace)):
    case = get_case(cid, ws, write=True)
    if not (case["detected_at"] - 3650 * 86400 < f.available_at <= time.time() + 60):
        raise HTTPException(422, "Record the fix once it is available. The time cannot be in the future")
    store.update_case(cid, None, ("human.fix_recorded", {"available_at": f.available_at}), fix_at=f.available_at)
    return {"ok": True}


@app.post("/api/cases/{cid}/approve")
def approve(cid: str, a: Approve, ws: str = Depends(workspace)):
    case = get_case(cid, ws, write=True)
    human = _human(case)
    if (human.get("decision") or {}).get("action") != "report":
        raise HTTPException(409, "Decide that this case must be reported first")
    doc = report.compose(store.product(case["product_id"]), case, a.stage)
    if doc["sha"] != a.sha:
        raise HTTPException(409, "The document changed since you opened it. Read it again before approving")
    if doc["missing"]:
        raise HTTPException(409, "Still empty: " + ", ".join(doc["missing"]))
    human["approvals"] = {**human.get("approvals", {}), a.stage: {"sha": a.sha, "at": time.time()}}
    store.update_case(cid, None, ("human.approved", {"stage": a.stage, "sha": a.sha}), human=human)
    return {"ok": True}


@app.post("/api/cases/{cid}/copy")
def copy(cid: str, ws: str = Depends(workspace)):
    case = get_case(cid, ws)
    if case["workspace"] != "public":
        raise HTTPException(409, "This case is already yours")
    if len(store.cases(ws)) > 60:
        raise HTTPException(429, "This workspace has reached its case limit")
    return {"id": seed.copy_case(store, case, ws)}


@app.post("/api/worker/kill")
def kill(ws: str = Depends(workspace)):
    if not any(c["workspace"] == ws and c["state"] == "running" for c in store.cases(ws)):
        raise HTTPException(409, "None of your cases is running right now")
    if not supervisor.kill():
        raise HTTPException(429, "The worker was stopped a moment ago. Wait 20 seconds")
    for c in store.cases(ws):
        if c["workspace"] == ws and c["state"] == "running":
            store.add_event(c["id"], "worker.killed", {"steps_saved": store.journal_size(c["id"])})
    return {"ok": True}


# -- exports ----------------------------------------------------------------
def _download(body: str, name: str, mime: str):
    return Response(body, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/cases/{cid}/export/{what}")
def export(cid: str, what: str, ws: str = Depends(workspace)):
    case = get_case(cid, ws)
    product = store.product(case["product_id"])
    if what in report.STAGES:
        return _download(report.markdown(product, case, report.documents(product, case)[what]), f"{case['cve']}-{what}.md", "text/markdown")
    if what == "openvex":
        return _download(json.dumps(report.openvex(product, case), indent=2, ensure_ascii=False), f"{case['cve']}.openvex.json", "application/json")
    if what == "audit":
        return _download(json.dumps({"chain": store.verify_chain(cid), "events": store.events(cid), "evidence": store.evidence(cid)},
                                    indent=1, ensure_ascii=False), f"{case['cve']}-audit.json", "application/json")
    raise HTTPException(404, "Unknown export")


@app.get("/")
def index():
    return FileResponse(ROOT / "web" / "index.html")


@app.get("/fonts/{name}")
def font(name: str):
    path = ROOT / "web" / "fonts" / name
    if not re.fullmatch(r"[a-z0-9-]+\.woff2", name) or not path.exists():
        return PlainTextResponse("Not found", 404)
    return FileResponse(path, headers={"Cache-Control": "public, max-age=31536000, immutable"})


@app.get("/{name}")
def asset(name: str):
    if name not in ("app.js", "style.css", "favicon.svg"):
        return PlainTextResponse("Not found", 404)
    return FileResponse(ROOT / "web" / name)
