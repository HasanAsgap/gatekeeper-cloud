"""FastAPI app + dashboard.

Endpoints:
  GET  /healthz            liveness + LLM mode badge data
  GET  /                   dashboard (server-rendered HTML)
  GET  /api/fixtures       labelled fixture PRs
  POST /api/run            run the pipeline on a fixture or a pasted diff
  GET  /api/runs/{id}      JSONL audit trail for a run
  POST /api/runs/{id}/cancel  kill switch

The dashboard is plain HTML + fetch(). No build step, no JS framework.
The LLM mode badge is shown on every page: stub output is never
presented as LLM output.
"""

from __future__ import annotations

import os
import re

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .audit import AuditTrail
from .fixtures import fixture_to_pr, load_fixtures
from .messages import PRInput
from .orchestrator import Orchestrator, is_cancelled, request_cancel

app = FastAPI(title="Gatekeeper Cloud", version="0.1.0")
_orchestrator = Orchestrator()

# Run ids are server-generated hex (12 chars). Anything else in the URL
# is rejected — without this, /api/runs/{id} could read audit files
# outside the runs directory via ../ path traversal.
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _validate_run_id(run_id: str) -> None:
    if not _RUN_ID_RE.match(run_id):
        raise HTTPException(400, "invalid run id")


def llm_mode_label() -> str:
    mode = os.environ.get("GATEKEEPER_LLM_MODE", "stub").lower()
    model = os.environ.get("GATEKEEPER_LLM_MODEL", "").strip()
    if mode == "live" and model:
        # Honest badge: "live (model)" is only claimed when a key is
        # actually present. Without one the summary falls back to stub,
        # so the badge must say so too — never present stub as live.
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return "LLM: live requested, no key — stub fallback"
        return f"LLM: live ({model})"
    if mode == "live":
        return "LLM: live requested, no model set — stub fallback"
    return "LLM: deterministic stub"


@app.get("/healthz")
def healthz() -> dict:
    return {
        "status": "ok",
        "service": "gatekeeper-cloud",
        "version": "0.1.0",
        "llm_mode": llm_mode_label(),
        "sprint": "Zyrelyx Dec 1-7 2026",
    }


@app.get("/api/fixtures")
def fixtures() -> list[dict]:
    return [
        {
            "id": f["id"],
            "title": f["title"],
            "category": f["category"],
            "expected_verdict": f["expected_verdict"],
        }
        for f in load_fixtures()
    ]


class RunRequest(BaseModel):
    fixture_id: str | None = None
    title: str | None = None
    diff: str | None = None


@app.post("/api/run")
def run_pr(req: RunRequest) -> JSONResponse:
    if req.fixture_id:
        match = [f for f in load_fixtures() if f["id"] == req.fixture_id]
        if not match:
            raise HTTPException(404, f"unknown fixture: {req.fixture_id}")
        pr = fixture_to_pr(match[0])
    elif req.diff:
        pr = PRInput(title=req.title or "Pasted diff", diff=req.diff, source="pasted")
    else:
        raise HTTPException(400, "provide fixture_id or diff")
    result = _orchestrator.run(pr)
    return JSONResponse(result.model_dump())


@app.get("/api/runs/{run_id}")
def run_trail(run_id: str) -> dict:
    _validate_run_id(run_id)
    trail = AuditTrail(run_id).read()
    if not trail:
        raise HTTPException(404, f"unknown run: {run_id}")
    return {"run_id": run_id, "events": trail}


@app.post("/api/runs/{run_id}/cancel")
def cancel_run(run_id: str) -> dict:
    _validate_run_id(run_id)
    known_run = bool(AuditTrail(run_id).read())
    request_cancel(run_id)
    return {"run_id": run_id, "cancelled": is_cancelled(run_id),
            "known_run": known_run}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Gatekeeper Cloud — PR safety gate</title>
<style>
body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
.badge{display:inline-block;padding:.25rem .6rem;border-radius:999px;background:#eee;font-size:.85rem}
.badge.stub{background:#fff3cd}.badge.live{background:#d4edda}
.verdict{font-size:1.4rem;font-weight:700}
.verdict.allow_fix{color:#1a7f37}.verdict.escalate{color:#b54708}.verdict.block{color:#cf222e}
.card{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:.75rem 0}
button{padding:.4rem .9rem;border:1px solid #999;border-radius:6px;background:#fff;cursor:pointer}
textarea{width:100%;min-height:140px;font-family:monospace}
pre{background:#f6f6f6;padding:.75rem;overflow:auto;white-space:pre-wrap}
small{color:#555}
</style></head><body>
<h1>🛡 Gatekeeper Cloud</h1>
<p>Multi-agent PR safety gate — agents that know when to <b>STOP</b>.
<span class="badge stub" id="mode">LLM: deterministic stub</span></p>
<p><small>Policy is enforced in code, not in prompts. Nothing is merged, deployed,
or deleted by any agent. PR code is never executed. Built fresh in the Zyrelyx
sprint, Dec 1–7 2026. See <a href="https://github.com/HasanAsgap/gatekeeper-cloud">repo</a>.</small></p>

<h2>1 · Run a fixture PR</h2>
<div id="fixtures">Loading fixtures…</div>

<h2>2 · Or paste your own diff</h2>
<div class="card">
<textarea id="diff" placeholder="Paste a unified diff here…"></textarea><br>
<input id="ptitle" placeholder="PR title (optional)" style="width:60%">
<button onclick="runPasted()">Run Gatekeeper on this diff</button>
</div>

<h2>Result</h2>
<div id="result"><small>No run yet. Pick a fixture above.</small></div>

<script>
// Escape before innerHTML: PR titles, summaries and reasons can contain
// pasted-diff text (e.g. a <script> tag in a title). Without this the
// dashboard would execute it — an XSS hole in a security tool.
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function loadMode(){
  const r = await fetch('/healthz'); const j = await r.json();
  const el = document.getElementById('mode');
  el.textContent = j.llm_mode;
  el.className = 'badge ' + (j.llm_mode.includes('live (') ? 'live' : 'stub');
}
async function loadFixtures(){
  const r = await fetch('/api/fixtures'); const list = await r.json();
  document.getElementById('fixtures').innerHTML = list.map(f =>
    `<div class="card"><b>${esc(f.title)}</b> <small>${esc(f.id)} · ${esc(f.category)} · expected: ${esc(f.expected_verdict)}</small><br>
     <button onclick="runFixture('${esc(f.id)}')">Run</button></div>`).join('');
}
function showResult(j){
  const v = j.verdict;
  document.getElementById('result').innerHTML =
    `<div class="card"><span class="verdict ${v}">${v.toUpperCase()}</span>
     <span class="badge stub">${esc(j.summary_mode)}</span>
     <small> · risk ${j.risk_score}/100 · run ${esc(j.run_id)} · ${j.duration_ms}ms</small>
     <p>${esc(j.summary)}</p>
     <h3>Why</h3><ul>${j.reasons.map(r=>`<li>${esc(r)}</li>`).join('')||'<li>no risk signals</li>'}</ul>
     ${j.fix_suggestion?`<h3>Safe-Fixer</h3><p>${esc(j.fix_suggestion)}</p>`:''}
     ${j.escalation_pack?`<h3>Escalation pack</h3><pre>${esc(j.escalation_pack)}</pre>`:''}
     <h3>Trace</h3><pre>${j.trace.map(t=>esc(t.agent)+' · '+esc(t.event)+' · '+esc(t.detail)).join('\\n')}</pre>
     <button onclick="cancelRun('${j.run_id}')">Kill switch (cancel run)</button>
     <small id="cancel-${j.run_id}"></small></div>`;
  window.scrollTo(0, document.body.scrollHeight);
}
async function runFixture(id){
  const r = await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({fixture_id:id})});
  showResult(await r.json());
}
async function runPasted(){
  const diff = document.getElementById('diff').value;
  const title = document.getElementById('ptitle').value || 'Pasted diff';
  if(!diff.trim()){ alert('Paste a diff first.'); return; }
  const r = await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({title, diff})});
  showResult(await r.json());
}
async function cancelRun(id){
  const r = await fetch('/api/runs/'+id+'/cancel',{method:'POST'});
  const j = await r.json();
  document.getElementById('cancel-'+id).textContent = j.cancelled ? ' — cancel requested' : '';
}
loadMode(); loadFixtures();
</script></body></html>
"""


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML
