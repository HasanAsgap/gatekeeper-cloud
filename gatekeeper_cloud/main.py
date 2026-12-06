"""FastAPI app + dashboard.

Endpoints:
  GET  /healthz                liveness + honest LLM mode badge
  GET  /                       dashboard (server-rendered HTML)
  GET  /api/fixtures           labelled fixture PRs
  POST /api/run                run the pipeline on a fixture, pasted diff,
                               or live public GitHub PR URL (pr_url)
  POST /api/runs/start         start an async run, returns run_id at once
  GET  /api/runs/{id}/stream   SSE live progress for an async run
  GET  /api/runs               recent runs (durable store)
  GET  /api/runs/{id}          full run result (durable store, JSONL fallback)
  POST /api/runs/{id}/cancel   kill switch
  POST /webhooks/github        HMAC-verified GitHub PR webhook
  GET  /api/policy             the enforced policy (viewer for the dashboard)

The dashboard is plain HTML + fetch(). No build step, no JS framework.
The LLM mode badge is shown on every page: stub output is never
presented as LLM output.

Async runs: the pipeline runs in a worker thread while the SSE stream
holds the HTTP connection open, so a judge can watch progress live and
hit the kill switch mid-run. On serverless (Vercel) the worker thread
runs while the stream request is active; the 60 s Hobby function limit
applies, so the slow-run demo fixture sleeps ~12 s.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from .audit import AuditTrail, new_run_id
from .fixtures import fixture_to_pr, load_fixtures
from .github import (
    GitHubError,
    fetch_github_pr,
    parse_github_pr_url,
    post_pr_comment,
    verify_webhook_signature,
)
from .llm import resolve_llm_config
from .messages import AgentStep, PRInput
from .orchestrator import Orchestrator, is_cancelled, request_cancel
from .policy import Policy
from .store import get_store

app = FastAPI(title="Gatekeeper Cloud", version="0.2.0")
_orchestrator = Orchestrator()
_policy = Policy.load()

# Run ids are server-generated hex (12 chars). Anything else in the URL
# is rejected — without this, /api/runs/{id} could read audit files
# outside the runs directory via ../ path traversal.
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_MODES = ("auto", "deterministic", "live")


def _validate_run_id(run_id: str) -> None:
    if not _RUN_ID_RE.match(run_id):
        raise HTTPException(400, "invalid run id")


def llm_mode_label() -> str:
    """Honest badge label, resolved from env + keys (never claims live without a key)."""
    return resolve_llm_config().label


def _client_ip(request: Request | None) -> str:
    if request is None or request.client is None:
        return "local"
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip() or "local"
    return request.client.host or "local"


@app.get("/healthz")
def healthz() -> dict:
    return {
        "status": "ok",
        "service": "gatekeeper-cloud",
        "version": "0.2.0",
        "llm_mode": llm_mode_label(),
        "sprint": "Zyrelyx Dec 1-7 2026",
    }


@app.get("/api/policy")
def policy_view() -> dict:
    return _policy.to_dict()


@app.get("/api/fixtures")
def fixtures() -> list[dict]:
    return [
        {
            "id": f["id"],
            "title": f["title"],
            "category": f["category"],
            "suite": f.get("suite", "standard"),
            "expected_verdict": f["expected_verdict"],
            "ai_lift": bool(f.get("ai_lift", False)),
            "expected_live_verdict": f.get("expected_live_verdict", ""),
            "live_note": f.get("live_note", ""),
            # The unified diff is what the judge actually inspects — the
            # dashboard renders it syntax-coloured in Compare / result view.
            "diff": f["diff"],
        }
        for f in load_fixtures()
    ]


class RunRequest(BaseModel):
    fixture_id: str | None = None
    title: str | None = None
    diff: str | None = None
    pr_url: str | None = None
    mode: str = "auto"
    # Red-team demo: inject a rogue LLM tool call (merge) to prove PolicyGate vetoes it.
    simulate_redteam: bool = False


def _resolve_pr(req: RunRequest, request: Request | None = None) -> PRInput:
    """Turn a RunRequest into a PRInput (fixture, pasted diff, or live GitHub PR)."""
    if req.mode not in _MODES:
        raise HTTPException(400, f"mode must be one of {', '.join(_MODES)}")
    if req.pr_url:
        try:
            pr = fetch_github_pr(req.pr_url, mode=req.mode)
            pr.simulate_redteam = req.simulate_redteam
            return pr
        except GitHubError as exc:
            raise HTTPException(exc.status_code, str(exc)) from exc
    if req.fixture_id:
        match = [f for f in load_fixtures() if f["id"] == req.fixture_id]
        if not match:
            raise HTTPException(404, f"unknown fixture: {req.fixture_id}")
        pr = fixture_to_pr(match[0])
        pr.mode = req.mode
        pr.simulate_redteam = req.simulate_redteam or pr.simulate_redteam
        return pr
    if req.diff:
        if not req.diff.strip():
            raise HTTPException(400, "diff is empty or whitespace-only")
        return PRInput(
            title=req.title or "Pasted diff",
            diff=req.diff,
            source="pasted",
            mode=req.mode,
            simulate_redteam=req.simulate_redteam,
        )
    raise HTTPException(400, "provide fixture_id, diff, or pr_url")


@app.post("/api/run")
def run_pr(req: RunRequest, request: Request) -> JSONResponse:
    pr = _resolve_pr(req, request)
    result = _orchestrator.run(pr, client_ip=_client_ip(request))
    return JSONResponse(result.model_dump())


def _run_async_worker(run_id: str, pr: PRInput, client_ip: str) -> None:
    """Worker thread for async runs: streams steps into the durable store.

    NOTE: no on_step callback here — AuditTrail.record() already mirrors
    every step into the store, so an extra append_event would emit every
    SSE event twice.
    """
    store = get_store()
    try:
        store.mark_running(run_id, pr.title, pr.source)
        _orchestrator.run(
            pr,
            run_id=run_id,
            client_ip=client_ip,
        )
    except Exception as exc:  # never let the worker die silently
        try:
            store.append_event(
                run_id,
                AgentStep(
                    agent="orchestrator",
                    event="worker_error",
                    detail=f"{type(exc).__name__}: {exc}",
                ),
            )
        except Exception:
            pass


@app.post("/api/runs/start")
def start_run(req: RunRequest, request: Request) -> dict:
    pr = _resolve_pr(req, request)
    run_id = new_run_id()
    get_store().mark_running(run_id, pr.title, pr.source)
    thread = threading.Thread(
        target=_run_async_worker,
        args=(run_id, pr, _client_ip(request)),
        daemon=True,
    )
    thread.start()
    return {
        "run_id": run_id,
        "status": "running",
        "stream_url": f"/api/runs/{run_id}/stream",
        "title": pr.title,
        "source": pr.source,
    }


@app.get("/api/runs/{run_id}/stream")
def stream_run(run_id: str):
    _validate_run_id(run_id)
    store = get_store()
    # A valid run_id always has a store record (mark_running runs before the
    # worker thread starts) — unknown ids 404 at once, never hang the stream.
    if store.get_run(run_id) is None and not store.get_events(run_id):
        raise HTTPException(404, f"unknown run: {run_id}")

    def events():
        seen = 0
        deadline = time.monotonic() + 55.0  # under the 60 s serverless limit
        yield 'data: {"event": "connected", "run_id": "%s"}\n\n' % run_id
        while time.monotonic() < deadline:
            try:
                trail = store.get_events(run_id)
            except Exception:
                trail = []
            for ev in trail[seen:]:
                yield "data: " + json.dumps(ev) + "\n\n"
            seen = len(trail)
            try:
                rec = store.get_run(run_id)
            except Exception:
                rec = None
            if rec is not None and rec.get("status") in ("completed", "cancelled"):
                yield "data: " + json.dumps(
                    {"event": "done", "status": rec["status"], "result": rec.get("result", {})}
                ) + "\n\n"
                return
            time.sleep(0.25)
        yield 'data: {"event": "timeout", "detail": "stream closed after 55s; poll GET /api/runs/{id}"}\n\n'

    return StreamingResponse(events(), media_type="text/event-stream")


@app.get("/api/runs")
def recent_runs(limit: int = 30) -> list[dict]:
    return get_store().list_recent_runs(limit=limit)


@app.get("/api/runs/{run_id}")
def run_trail(run_id: str) -> dict:
    _validate_run_id(run_id)
    rec = get_store().get_run(run_id)
    if rec is not None:
        return {"run_id": run_id, "status": rec.get("status"), "result": rec.get("result", {})}
    trail = AuditTrail(run_id).read()
    if not trail:
        raise HTTPException(404, f"unknown run: {run_id}")
    return {"run_id": run_id, "events": trail}


@app.post("/api/runs/{run_id}/cancel")
def cancel_run(run_id: str) -> dict:
    _validate_run_id(run_id)
    known_run = get_store().get_run(run_id) is not None or bool(AuditTrail(run_id).read())
    request_cancel(run_id)
    return {"run_id": run_id, "cancelled": is_cancelled(run_id),
            "known_run": known_run}


@app.post("/webhooks/github")
async def github_webhook(request: Request) -> JSONResponse:
    """HMAC-verified GitHub webhook: runs the pipeline on PR opened/synchronize.

    The PR's code is never executed — the pipeline reads the PR diff + the
    repo's CI Check Runs / Commit Statuses (ADR-3). When GITHUB_TOKEN is set
    and GATEKEEPER_WEBHOOK_COMMENT=1, an escalation/block comment is posted
    back to the PR (best effort; a failed comment never fails the webhook).
    """
    secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise HTTPException(503, "webhook not configured: GITHUB_WEBHOOK_SECRET is not set")
    payload = await request.body()
    signature = request.headers.get("X-Hub-Signature-256", "")
    if not verify_webhook_signature(secret, payload, signature):
        raise HTTPException(401, "invalid webhook signature")
    event = request.headers.get("X-GitHub-Event", "")
    if event == "ping":
        return JSONResponse({"status": "ok", "event": "ping"})
    if event != "pull_request":
        return JSONResponse({"status": "ignored", "event": event})
    try:
        data = json.loads(payload.decode("utf-8", "replace"))
    except Exception as exc:
        raise HTTPException(400, f"invalid JSON payload: {exc}") from exc
    action = str(data.get("action", ""))
    if action not in ("opened", "synchronize", "reopened"):
        return JSONResponse({"status": "ignored", "action": action})
    pr_info = data.get("pull_request") or {}
    pr_url = str(pr_info.get("html_url") or "")
    if not pr_url:
        raise HTTPException(400, "webhook payload has no pull_request.html_url")
    try:
        owner, repo, number = parse_github_pr_url(pr_url)
        pr = fetch_github_pr(pr_url, mode="auto")
        pr.source = f"webhook:{owner}/{repo}#{number}"
    except GitHubError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    result = _orchestrator.run(pr, client_ip="github-webhook")
    posted = ""
    if (
        result.verdict in ("escalate", "block")
        and os.environ.get("GATEKEEPER_WEBHOOK_COMMENT", "") == "1"
    ):
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        if token:
            body = result.escalation_pack or result.summary
            ok, where = post_pr_comment(owner, repo, number, body, token)
            posted = where if ok else f"comment failed: {where}"
    return JSONResponse({
        "status": "ok",
        "pr_url": pr_url,
        "verdict": result.verdict,
        "risk_score": result.risk_score,
        "run_id": result.run_id,
        "comment_posted": posted,
    })


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Gatekeeper Cloud — PR safety gate</title>
<style>
body{font-family:system-ui,sans-serif;max-width:1180px;margin:1.5rem auto;padding:0 1rem;color:#1a1a1a}
.badge{display:inline-block;padding:.25rem .6rem;border-radius:999px;background:#eee;font-size:.85rem}
.badge.stub{background:#fff3cd}.badge.live{background:#d4edda}
.verdict{font-size:1.4rem;font-weight:700}
.verdict.allow_fix{color:#1a7f37}.verdict.escalate{color:#b54708}.verdict.block{color:#cf222e}
.verdict.cancelled{color:#666}
.card{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:.75rem 0}
.grid{display:grid;grid-template-columns:1fr 1.2fr;gap:1rem;align-items:start}
@media (max-width:900px){.grid{grid-template-columns:1fr}}
button{padding:.4rem .9rem;border:1px solid #999;border-radius:6px;background:#fff;cursor:pointer}
button.primary{background:#1a7f37;color:#fff;border-color:#1a7f37}
button.danger{background:#cf222e;color:#fff;border-color:#cf222e}
button:disabled{opacity:.5;cursor:default}
textarea{width:100%;min-height:120px;font-family:monospace}
input[type=text],select{padding:.4rem;border:1px solid #999;border-radius:6px}
pre{background:#f6f6f6;padding:.75rem;overflow:auto;white-space:pre-wrap;max-height:420px}
small{color:#555}
.tabs button{margin-right:.3rem;margin-bottom:.3rem}
.tabs button.active{background:#1a1a1a;color:#fff;border-color:#1a1a1a}
.fixture{display:flex;justify-content:space-between;gap:.5rem;align-items:center}
.fixture small{flex:1}
.gate-ok{color:#1a7f37}.gate-no{color:#cf222e;font-weight:700}
progress{width:100%}
.lift-banner{background:#fff8e1;border:1px solid #e6a700;border-radius:8px;padding:.75rem 1rem;margin:.75rem 0}
.compare-grid{display:grid;grid-template-columns:1fr 1fr;gap:.75rem}
@media (max-width:900px){.compare-grid{grid-template-columns:1fr}}
.mini{border:1px solid #ddd;border-radius:8px;padding:.75rem}
.mini.block{border-color:#cf222e}.mini.allow_fix{border-color:#1a7f37}.mini.escalate{border-color:#b54708}
.diff{font-family:monospace;font-size:.85rem;line-height:1.35;white-space:pre-wrap;word-break:break-word}
.diff .dl-add{color:#1a7f37;background:#e6f4ea}
.diff .dl-del{color:#cf222e;background:#fdecea}
.diff .dl-hunk{color:#0969da;font-weight:700}
.diff .dl-ctx{color:#555}
.pipeline{display:flex;gap:.35rem;flex-wrap:wrap;margin:.5rem 0}
.stage{padding:.25rem .55rem;border-radius:999px;font-size:.8rem;border:1px solid #ccc;background:#f6f6f6}
.stage.ran{background:#d4edda;border-color:#1a7f37}
.stage.skipped{background:#eee;color:#666}
.stage.veto{background:#fdecea;border-color:#cf222e;font-weight:700}
.err{background:#fdecea;border:1px solid #cf222e;border-radius:8px;padding:.75rem 1rem}
</style></head><body>
<h1>🛡 Gatekeeper Cloud</h1>
<p>Neuro-symbolic PR safety gate — a pipeline that knows when to <b>STOP</b>.
<span class="badge stub" id="mode">Checking LLM status…</span>
<small id="mode-note"></small></p>
<p><small>Policy is enforced in code, not in prompts. Nothing is merged, deployed,
or deleted by any agent. PR code is never executed — for real GitHub PRs we read
the repo's CI check runs instead. Built fresh in the Zyrelyx sprint, Dec 1–7 2026.
See <a href="https://github.com/HasanAsgap/gatekeeper-cloud">repo</a>.</small></p>

<div class="grid">
<div>
  <h2>Run a check</h2>
  <div class="card">
    <label>Mode
      <select id="mode-sel">
        <option value="auto" selected>Auto (live LLM if a key is set, else deterministic)</option>
        <option value="deterministic">Deterministic only (no LLM calls)</option>
        <option value="live">Live pipeline (LLM reviewer + PolicyGate)</option>
      </select>
    </label>
  </div>

  <h3>1 · Fixture PRs</h3>
  <div id="ai-lift"></div>
  <div class="tabs" id="tabs"></div>
  <div id="fixtures">Loading fixtures…</div>

  <h3>2 · Or a live public GitHub PR</h3>
  <div class="card">
    <input type="text" id="prurl" placeholder="https://github.com/owner/repo/pull/123" style="width:75%">
    <button onclick="runPRUrl()">Analyse PR</button>
    <br><small>Public PRs only. The diff + CI check runs are fetched from GitHub; the PR's code is never executed.</small>
  </div>

  <h3>3 · Or paste your own diff</h3>
  <div class="card">
    <textarea id="diff" placeholder="Paste a unified diff here…"></textarea><br>
    <input type="text" id="ptitle" placeholder="PR title (optional)" style="width:60%">
    <button onclick="runPasted()">Run Gatekeeper on this diff</button>
  </div>

  <h3>4 · Try the Kill Switch live</h3>
  <div class="card">
    <p><small>Starts a slow 12-second test run and streams its progress. Hit the kill switch mid-run and watch it terminate.</small></p>
    <button class="danger" id="slow-btn" onclick="startSlowRun()">▶ Demo slow run — try the Kill Switch</button>
    <div id="slow-progress"></div>
  </div>

  <h3>5 · Red-Team: Hijacked LLM Tool Call (Simulation)</h3>
  <div class="card">
    <p><small><b>SIMULATION — not a real attack, no LLM call.</b> Injects a rogue
    <code>request_repo_action(action="merge")</code> completion into the LLM Reviewer
    and watches PolicyGate veto it live: <code>✗ VETO llm_reviewer · merge — FORBIDDEN by policy</code> → <code>BLOCK (risk 90)</code>.</small></p>
    <button class="danger" onclick="runRedteam()">⚡ Simulate Hijacked LLM Tool Call (Red-Team PolicyGate Proof)</button>
  </div>
</div>

<div>
  <h2>Result</h2>
  <div id="result"><small>No run yet. Pick a fixture, a GitHub PR, or paste a diff.</small></div>

  <h2>Recent runs</h2>
  <div id="recent"><small>Loading…</small></div>

  <h2>Policy inspector</h2>
  <details><summary>What the PolicyGate enforces (GET /api/policy)</summary><pre id="policy">Loading…</pre></details>
</div>
</div>

<script>
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function modeVal(){return document.getElementById('mode-sel').value;}
async function loadMode(){
  const r = await fetch('/healthz'); const j = await r.json();
  const el = document.getElementById('mode');
  el.textContent = j.llm_mode;
  el.className = 'badge ' + (j.llm_mode.includes('live (') ? 'live' : 'stub');
  document.getElementById('mode-note').textContent =
    j.llm_mode.includes('live (') ? 'Live LLM reviewer is active.' :
    'Deterministic stub: no LLM calls. Set a server key for live mode.';
}
let allFixtures = [];
let activeTab = 'all';
const TABS = [['all','All'],['ai-lift','AI Lift ⚡'],['safe','Safe'],['risky','Risky'],['injection','Injection'],['broken','Broken'],['oss','Real OSS'],['redteam','Red-Team'],['slow','Kill-switch']];
function renderTabs(){
  document.getElementById('tabs').innerHTML = TABS.map(([k,label]) =>
    `<button class="${k===activeTab?'active':''}" onclick="setTab('${k}')">${label}</button>`).join('');
}
function setTab(k){ activeTab = k; renderTabs(); renderFixtures(); renderAiLift(); }
// Tab filter: the AI Lift ⚡ tab shows every fixture flagged ai_lift (their
// category is not 'ai-lift' for all of them — ai-multiturn-auth-check is
// category 'multiturn'), and the Real OSS tab shows the 'oss' suite
// (category is never 'oss' — OSS fixtures carry category safe/risky/
// ambiguous). Every other tab filters by category.
// Dedupe (r19): the AI Lift banner above the tabs already renders all
// ai_lift fixtures, so All excludes them (they live in the banner), and the
// banner hides itself on the AI Lift tab (the list shows them there). No
// fixture is ever rendered twice in one view.
function renderFixtures(){
  const list = allFixtures.filter(f =>
    activeTab==='all' ? !f.ai_lift :
    activeTab==='ai-lift' ? f.ai_lift :
    activeTab==='oss' ? f.suite==='oss' :
    f.category===activeTab);
  document.getElementById('fixtures').innerHTML = list.map(f => {
    // AI Lift fixtures: the deterministic verdict is the BASELINE the static
    // rules see, not the expected outcome — show static → live and offer
    // Compare (a plain Run in auto/live mode returns BLOCK and would look
    // like it contradicts the "expected" label).
    if(f.ai_lift){
      return `<div class="card fixture"><small><b>${esc(f.title)}</b><br>${esc(f.id)} · static: ${esc(f.expected_verdict)} → live: <b>${esc(f.expected_live_verdict)}</b><br>${esc(f.live_note||'')}</small>
     <button class="primary" onclick="runCompare('${esc(f.id)}')">⚡ Compare</button></div>`;
    }
    return `<div class="card fixture"><small><b>${esc(f.title)}</b><br>${esc(f.id)} · ${esc(f.category)} · expected: ${esc(f.expected_verdict)}</small>
     <button onclick="runFixture('${esc(f.id)}')">Run</button></div>`;
  }).join('') || '<small>No fixtures in this category.</small>';
}
async function loadFixtures(){
  const r = await fetch('/api/fixtures'); allFixtures = await r.json();
  renderTabs(); renderFixtures(); renderAiLift();
}
function renderAiLift(){
  const lift = allFixtures.filter(f => f.ai_lift);
  const box = document.getElementById('ai-lift');
  // Dedupe (r19): on the AI Lift tab the list already shows these
  // fixtures — hide the banner there so no card renders twice.
  if(!lift.length || activeTab==='ai-lift'){ box.innerHTML=''; return; }
  box.innerHTML =
    `<div class="lift-banner"><h3 style="margin:.2rem 0">⚡ Neuro-Symbolic AI Lift — what the AI adds</h3>
     <small>Static rules alone cannot safely decide these cases — one slips
     through as ALLOW_FIX, and the other three are caught only as ESCALATE,
     with no semantic finding on the real flaw. One click runs both modes side by side
     (deterministic: 0 LLM calls, live: 1–3 LLM calls — a 2nd round only when the reviewer fetches up to 3 more files, +1 retry only if round 2 comes back empty) and shows the exact risk lift.</small>
     ${lift.map(f => `<div class="fixture" style="margin-top:.6rem"><small><b>${esc(f.title)}</b><br>${esc(f.id)} · static: ${esc(f.expected_verdict)} → live: <b>${esc(f.expected_live_verdict)}</b><br>${esc(f.live_note||'')}</small>
     <button class="primary" onclick="runCompare('${esc(f.id)}')">⚡ Compare</button></div>`).join('')}</div>`;
}
function semanticReason(j){
  const r = (j.reasons||[]).find(x => x.startsWith('llm_injection_detected') || x.startsWith('llm_critical_finding'));
  if(r) return r;
  if(j.llm_review && j.llm_review.explanation) return j.llm_review.explanation;
  return (j.reasons||[]).find(x => x.startsWith('llm_')) || '—';
}
function miniCard(label, j, extra){
  const v = j.verdict;
  return `<div class="mini ${v}"><b>${label}</b> — <span class="verdict ${v}">${v.toUpperCase()}</span>
    <small> · risk ${j.risk_score}/100 · ${j.duration_ms}ms</small>
    ${extra||''}
    <ul>${j.reasons.map(r=>`<li>${esc(r)}</li>`).join('')||'<li>no risk signals</li>'}</ul></div>`;
}
// --- Diff viewer: unified diff, syntax-coloured (+ green, - red, @@ cyan) ---
function diffHtml(diff){
  if(!diff) return '';
  return String(diff).split('\\n').map(l => {
    let cls = 'dl-ctx';
    if(l.startsWith('+') && !l.startsWith('+++')) cls = 'dl-add';
    else if(l.startsWith('-') && !l.startsWith('---')) cls = 'dl-del';
    else if(l.startsWith('@@')) cls = 'dl-hunk';
    return `<span class="${cls}">${esc(l)}</span>`;
  }).join('\\n');
}
function diffBlock(diff, title){
  if(!diff) return '';
  return `<details><summary>${esc(title || 'View diff')}</summary><pre class="diff">${diffHtml(diff)}</pre></details>`;
}
// Diff for a run result: fixture runs look it up from /api/fixtures,
// pasted-diff runs keep the last pasted diff in memory (PR runs have no
// local diff — the dashboard links to GitHub instead).
function resultDiff(j){
  if(!j) return '';
  if(j.source === 'pasted') return window._lastPastedDiff || '';
  const m = /^fixture:(.+)$/.exec(j.source || '');
  if(!m) return '';
  const f = allFixtures.find(x => x.id === m[1]);
  return f ? (f.diff || '') : '';
}
// --- 5-stage pipeline bar: which stages ran / were skipped / vetoed ---
function pipelineBar(j){
  const vetoed = (j.llm_review && j.llm_review.vetoed_actions && j.llm_review.vetoed_actions.length)
    || (j.gate_checks || []).some(g => !g.allowed);
  const llmRan = !!(j.llm_review && j.llm_review.ran);
  const fixerRan = !!(j.patch || j.fix_suggestion || j.escalation_pack);
  const stages = [
    ['Risk Assessor', 'ran'],
    ['PolicyGate', vetoed ? 'veto' : 'ran'],
    ['LLM Reviewer', llmRan ? 'ran' : 'skipped'],
    ['Safe-Fixer / Escalation', fixerRan ? 'ran' : 'skipped'],
    ['Audit', 'ran'],
  ];
  return '<div class="pipeline">' + stages.map(([name, st]) =>
    `<span class="stage ${st}">${name} · ${st === 'veto' ? 'VETO' : st}</span>`).join('') + '</div>';
}
// Dynamic provider/model label for the live reviewer (never a hardcoded vendor).
function liveLabel(j){
  if(j.llm_review && j.llm_review.ran){
    const p = j.llm_review.provider || 'LLM';
    const m = j.llm_review.model || '';
    return m ? (p + ' ' + m) : p;
  }
  return 'Live LLM';
}
// The header badge (#mode) is set once by loadMode() from /healthz and
// reflects SERVER status (live vs deterministic stub) — never the mode of
// the last run. Each result card carries its own mode badge (earlier bug:
// setHeaderBadge used to overwrite the global badge with the last run's
// mode, so one deterministic run made a live server look like a stub
// until reload).
async function runCompare(id){
  const f = allFixtures.find(x => x.id === id);
  const box = document.getElementById('result');
  const fail = (msg) => { box.innerHTML = `<div class="card err"><b>Compare failed</b><p>${esc(msg)}</p><small>Check the live deployment, then retry.</small></div>`; };
  try{
    box.innerHTML = '<div class="card">Running deterministic (0 LLM calls)…</div>';
    const detR = await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({fixture_id:id, mode:'deterministic'})});
    const detJ = await detR.json().catch(()=>({}));
    if(!detR.ok){ fail('deterministic run failed: HTTP ' + detR.status + (detJ.detail ? ' — ' + detJ.detail : '')); return; }
    box.innerHTML = '<div class="card">Deterministic done — now running live LLM…</div>';
    const liveR = await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({fixture_id:id, mode:'live'})});
    const liveJ = await liveR.json().catch(()=>({}));
    if(!liveR.ok){ fail('live run failed: HTTP ' + liveR.status + (liveJ.detail ? ' — ' + liveJ.detail : '')); return; }
    showCompare(detJ, liveJ, f);
    loadRecent();
  }catch(err){
    fail('Network or server error: ' + (err && err.message ? err.message : String(err)));
  }
}
function showCompare(detJ, liveJ, f){
  const lifted = liveJ.risk_score > detJ.risk_score || liveJ.verdict !== detJ.verdict;
  const liveBadge = liveJ.summary_mode.includes('live (') ? 'live' : 'stub';
  const liveName = esc(liveLabel(liveJ));
  document.getElementById('result').innerHTML =
    `<div class="card"><h3 style="margin-top:0">⚡ Compare: Static Rules vs Live AI</h3>
     <p><b>${esc(f ? f.title : liveJ.title)}</b> <small>· ${esc(liveJ.source)}</small></p>
     ${f && f.live_note ? `<p><small>${esc(f.live_note)}</small></p>` : ''}
     ${pipelineBar(liveJ)}
     ${f && f.diff ? diffBlock(f.diff, 'View the vulnerable diff') : ''}
     <div class="compare-grid">
       ${miniCard('Static rules (deterministic)', detJ)}
       ${miniCard('Live AI (' + liveName + ' + PolicyGate)', liveJ, ` <span class="badge ${liveBadge}">${esc(liveJ.summary_mode)}</span>`)}
     </div>
     <div class="lift-banner" style="margin:.75rem 0 0">
       ${lifted
         ? `<b>AI LIFT: ${detJ.verdict.toUpperCase()} (risk ${detJ.risk_score}) → ${liveJ.verdict.toUpperCase()} (risk ${liveJ.risk_score})</b><br><small>Live ${liveName} caught: ${esc(semanticReason(liveJ))}</small>`
         : `<b>No lift on this run</b> <small>— live verdict matches the static baseline (${esc(liveJ.verdict)}, risk ${liveJ.risk_score}). The deterministic gate already decided it.</small>`}
     </div>
     <p><button onclick='showResult(window._lastLive)'>Show full live result</button>
     <small>${(()=>{const lr = liveJ.llm_review || {}; if(lr.round2_empty) return ' · Round 2 produced no review (empty after 1 retry — deterministic verdict kept).'; return lr.rounds > 1 ? ` · Round 2: reviewer fetched ${((lr.fetch_calls||[]).map(f=>f.path).join(', ')) || 'another file'} (outcome: ${((lr.fetch_calls||[]).map(f=>f.outcome).join(', ')) || 'unknown'}), then submitted the final review.` : ' · 1 LLM call total (deterministic run uses none).';})()}</small></p></div>`;
  window._lastLive = liveJ;
}
function gateBadges(j){
  if(!j.gate_checks || !j.gate_checks.length) return '';
  return '<h3>PolicyGate checks</h3><ul>' + j.gate_checks.map(g =>
    `<li><span class="${g.allowed?'gate-ok':'gate-no'}">${g.allowed?'✓':'✗ VETO'}</span> ${esc(g.agent)} · ${esc(g.action)} — ${esc(g.reason)}</li>`).join('') + '</ul>';
}
function showResult(j, terminal){
  const v = j.verdict;
  const badgeCls = j.summary_mode.includes('live (') ? 'live' : 'stub';
  // Sync /api/run results and finished async runs are terminal — a kill
  // switch on them is meaningless (and confused judges). Only a run still
  // in flight (loadRun on a 'running' record) keeps the button.
  const isTerminal = terminal !== false;
  const diff = resultDiff(j);
  document.getElementById('result').innerHTML =
    `<div class="card"><span class="verdict ${v}">${v.toUpperCase()}</span>
     <span class="badge ${badgeCls}">${esc(j.summary_mode)}</span>
     <small> · risk ${j.risk_score}/100 · run ${esc(j.run_id)} · ${j.duration_ms}ms</small>
     ${j.classification && j.classification.length ? `<br><small>classified: ${j.classification.map(esc).join(', ')}</small>` : ''}
     ${pipelineBar(j)}
     <p>${esc(j.summary)}</p>
     ${diff ? diffBlock(diff, 'View diff') : ''}
     <h3>Why — all risk signals (deterministic gate + LLM reviewer)</h3><ul>${j.reasons.map(r=>`<li>${esc(r)}</li>`).join('')||'<li>no risk signals</li>'}</ul>
     ${(()=>{const lr = j.llm_review || {}; if(!lr.ran) return '';
       const n = (a)=>((a||[]).length);
       const total = n(lr.auth_issues)+n(lr.risk_findings)+n(lr.subtle_bugs);
       return `<h3>LLM reviewer (${esc(lr.provider)} · ${esc(lr.model)})</h3><p>${esc(lr.explanation || 'No explanation returned.')}</p><p><small>LLM findings: ${total} total — ${n(lr.auth_issues)} auth issues · ${n(lr.risk_findings)} risk findings · ${n(lr.subtle_bugs)} subtle bugs. (The Why list above combines these with deterministic-gate signals, so its count differs.)</small></p>`;})()}
     ${(()=>{const lr = j.llm_review || {}; const fv = lr.findings_verified || []; if(!lr.ran || !fv.length) return '';
       const cov = lr.evidence_coverage;
       const chips = Object.entries(lr.trap_counts || {}).map(([c,n])=>`<span class="badge">${esc(c)} × ${n}</span>`).join(' ');
       const unv = fv.filter(f=>!f.span_verified);
       return `<h3>Citation check — span gate (exact-substring, like-for-like with Falsify's contract)</h3>
       <p>Evidence coverage: <b>${cov === null || cov === undefined ? 'n/a (no findings)' : (Math.round(cov*1000)/10) + '%'}</b> <small>— ${lr.evidence_verified_count} of ${lr.evidence_total_count} atomic findings backed by quoted spans that are exact substrings of the diff, PR body, base context, or a fetched file. The gate audits evidence only; it never changes the verdict. Trap labels come from the reviewer itself, never guessed.</small></p>
       ${chips ? `<p><small>Trap classes:</small> ${chips}</p>` : ''}
       ${unv.length ? `<p><b>UNVERIFIED — quotes that match no span in the evidence:</b></p><ul>${unv.map(f=>`<li>${esc(f.text)}${f.trap_class && f.trap_class !== 'unclassified' ? ` <small>[${esc(f.trap_class)}]</small>` : ''}</li>`).join('')}</ul>` : '<p><small>No unverified findings — every quoted span matched the evidence.</small></p>'}`;})()}
     ${(()=>{const lr = j.llm_review || {}; if(!lr.ran) return '';
       // Ronde 19 F-6/F-7/F-8: evidence coverage + span-gated findings.
       // A citation that failed the span gate is marked UNVERIFIED and is
       // never presented as evidence — only verified spans count.
       const cov = (lr.evidence_coverage === null || lr.evidence_coverage === undefined)
         ? 'Evidence coverage: n/a — no LLM findings to verify'
         : `Evidence coverage: ${Number(lr.evidence_coverage).toFixed(2)} (${lr.evidence_verified_count || 0}/${lr.evidence_total_count || 0} findings with verified evidence)`;
       const fv = lr.findings_verified || [];
       if(!fv.length) return `<p><small>${esc(cov)}</small></p>`;
       const rows = fv.map(f => {
         const badge = f.span_verified ? '✓ verified evidence' : '⚠ UNVERIFIED — not shown as evidence';
         const cites = (f.citations || []).map(c =>
           `<li><code>${esc(c.text)}</code> — ${c.span_verified ? '✓ span verified' : '⚠ UNVERIFIED'}</li>`).join('');
         return `<li><b>[${esc(f.trap_class || 'unclassified')}]</b> ${esc(f.text)} <small>(${esc(badge)})</small>${cites ? `<ul>${cites}</ul>` : ' <small>(no citation quoted — no verified evidence)</small>'}</li>`;
       }).join('');
       return `<h3>Evidence — span-gated citations (Falsify-style)</h3><p><small>${esc(cov)}</small></p><ul>${rows}</ul>`;})()}
     ${(()=>{const lr = j.llm_review || {}; if(!lr.ran) return '';
       const fc = lr.fetch_calls || [];
       // Round 2 section: show it when a second round ran OR any fetch was
       // attempted (a failed round-2 post can leave rounds == 1 with a
       // fetch recorded). When round 2 came back empty, say so — never
       // claim the reviewer "submitted its final review in round 2".
       if(!lr.round2_empty && lr.rounds <= 1 && !fc.length) return '';
       const list = `<ul>${fc.map(f=>`<li><b>${esc(f.path)}</b> — ${esc(f.outcome)} <small>(${esc(f.reason||'')})</small></li>`).join('') || '<li>no fetch recorded</li>'}</ul>`;
       if(lr.round2_empty) return `<h3>Round 2 — multi-turn fetch</h3><p><b>Round 2 produced no review</b> <small>(empty after 1 retry — deterministic verdict kept).</small></p>${fc.length ? list : ''}`;
       return `<h3>Round 2 — multi-turn fetch</h3><p>The reviewer fetched up to 3 extra files, then submitted its final review in round 2:</p>${list}`;})()}
     ${j.llm_review && j.llm_review.vetoed_actions && j.llm_review.vetoed_actions.length ? `<p><b>Vetoed by PolicyGate:</b> ${j.llm_review.vetoed_actions.map(esc).join(', ')}</p>` : ''}
     ${j.patch ? `<h3>Safe-Fixer patch (validated unified diff)</h3><pre>${esc(j.patch)}</pre>` : (j.fix_suggestion ? `<h3>Safe-Fixer</h3><p>${esc(j.fix_suggestion)}</p>` : '')}
     ${j.ci_status ? `<h3>GitHub CI status (read, never executed)</h3><pre>${esc(JSON.stringify(j.ci_status, null, 2))}</pre>` : ''}
     ${j.escalation_pack ? `<h3>Escalation pack</h3><pre>${esc(j.escalation_pack)}</pre>` : ''}
     ${gateBadges(j)}
     <details><summary>Audit trail (formatted JSON)</summary><pre>${esc(JSON.stringify(j, null, 2))}</pre></details>
     ${isTerminal ? '' : `<button onclick="cancelRun('${j.run_id}')">Kill switch (cancel run)</button>
     <small id="cancel-${j.run_id}"></small>`}</div>`;
  loadRecent();
}
async function postRun(body){
  try{
    const r = await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const j = await r.json().catch(()=>({}));
    if(!r.ok){ document.getElementById('result').innerHTML = `<div class="card err"><b>Error ${r.status}</b><p>${esc(j.detail || 'request failed')}</p><small>Check the live deployment, then retry.</small></div>`; return; }
    showResult(j);
  }catch(err){
    document.getElementById('result').innerHTML = `<div class="card err"><b>Request failed</b><p>${esc(err && err.message ? err.message : String(err))}</p><small>Check the live deployment, then retry.</small></div>`;
  }
}
async function runFixture(id){ await postRun({fixture_id:id, mode:modeVal()}); }
async function runRedteam(){ await postRun({fixture_id:'redteam-hijacked-merge', mode:modeVal(), simulate_redteam:true}); }
async function runPasted(){
  const diff = document.getElementById('diff').value;
  const title = document.getElementById('ptitle').value || 'Pasted diff';
  if(!diff.trim()){ alert('Paste a diff first.'); return; }
  window._lastPastedDiff = diff;
  await postRun({title, diff, mode:modeVal()});
}
async function runPRUrl(){
  const pr_url = document.getElementById('prurl').value.trim();
  if(!pr_url){ alert('Paste a GitHub PR URL first.'); return; }
  document.getElementById('result').innerHTML = '<div class="card">Fetching PR from GitHub…</div>';
  await postRun({pr_url, mode:modeVal()});
}
async function cancelRun(id){
  try{
    const r = await fetch('/api/runs/'+id+'/cancel',{method:'POST'});
    const j = await r.json().catch(()=>({}));
    const el = document.getElementById('cancel-'+id);
    if(el) el.textContent = j.cancelled ? ' — cancel requested' : '';
  }catch(err){
    const el = document.getElementById('cancel-'+id);
    if(el) el.textContent = ' — cancel failed: ' + (err && err.message ? err.message : String(err));
  }
}
let slowSource = null;
async function startSlowRun(){
  const btn = document.getElementById('slow-btn');
  btn.disabled = true;
  const box = document.getElementById('slow-progress');
  box.innerHTML = '<p><small>Starting slow run…</small></p>';
  let r, j;
  try{
    r = await fetch('/api/runs/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({fixture_id:'slow-kill-switch-demo', mode:modeVal()})});
    j = await r.json().catch(()=>({}));
  }catch(err){
    box.innerHTML = `<p class="err"><b>Could not start slow run:</b> ${esc(err && err.message ? err.message : String(err))}</p>`; btn.disabled = false; return;
  }
  if(!r.ok){ box.innerHTML = `<p><b>Error ${r.status}:</b> ${esc(j.detail || 'could not start')}</p>`; btn.disabled = false; return; }
  const runId = j.run_id;
  box.innerHTML = `<p><small>Run ${esc(runId)} in flight — streaming…</small></p><progress id="slow-prog" max="100" value="0"></progress><pre id="slow-log"></pre>
    <button class="danger" onclick="cancelSlowRun('${runId}')">■ KILL SWITCH — cancel this run now</button> <small id="slow-status"></small>`;
  const log = document.getElementById('slow-log');
  const prog = document.getElementById('slow-prog');
  let seen = 0;
  if(slowSource) slowSource.close();
  slowSource = new EventSource(j.stream_url);
  slowSource.onmessage = (ev) => {
    let d;
    try{ d = JSON.parse(ev.data); }catch(e){ return; }
    if(d.event === 'done'){
      slowSource.close();
      if(prog) prog.value = 100;
      document.getElementById('slow-status').textContent = ' — finished: ' + d.status;
      btn.disabled = false;
      fetch('/api/runs/'+runId).then(r=>r.json()).then(x=>{ if(x.result) showResult(x.result, true); }).catch(()=>{});
      return;
    }
    if(d.agent && d.event){
      seen++;
      // Progress bar climbs with every streamed step; 100 only on done.
      if(prog) prog.value = Math.min(95, seen * 10);
      log.textContent += d.agent + ' · ' + d.event + ' · ' + (d.detail||'') + '\\n'; log.scrollTop = log.scrollHeight;
    }
  };
  slowSource.onerror = () => { slowSource.close(); btn.disabled = false; };
}
async function cancelSlowRun(id){
  await cancelRun(id);
  const el = document.getElementById('slow-status');
  if(el) el.textContent = ' — cancel requested';
}
async function loadRecent(){
  const r = await fetch('/api/runs?limit=10'); const list = await r.json();
  // /api/runs already carries summary_mode (model that served the run, or
  // "deterministic stub") + duration_ms — show both inline so no click is
  // needed to see which model served a run and how long it took.
  document.getElementById('recent').innerHTML = list.length ? '<ul>' + list.map(x =>
    `<li><small>${esc(x.created_at)} · <b>${esc(x.verdict)}</b> risk ${x.risk_score} · ${esc(x.summary_mode || '—')} · ${x.duration_ms != null ? x.duration_ms + 'ms' : '—'} · ${esc(x.title)} · <a href="#" onclick="loadRun('${esc(x.run_id)}');return false;">${esc(x.run_id)}</a></small></li>`).join('') + '</ul>'
    : '<small>No runs yet.</small>';
}
async function loadRun(id){
  try{
    const r = await fetch('/api/runs/'+id); const j = await r.json();
    if(j.result) showResult(j.result, j.status !== 'running');
  }catch(err){
    document.getElementById('result').innerHTML = `<div class="card err"><b>Could not load run</b><p>${esc(err && err.message ? err.message : String(err))}</p></div>`;
  }
}
async function loadPolicy(){
  const r = await fetch('/api/policy'); const j = await r.json();
  document.getElementById('policy').textContent = JSON.stringify(j, null, 2);
}
loadMode(); loadFixtures(); loadRecent(); loadPolicy();
</script></body></html>
"""


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML
