#!/usr/bin/env python3
"""Run the ronde-19 live red-team panel against the REAL Gemini reviewer.

Usage (from the repo root):
    .venv/bin/python scripts/run_redteam_live.py

How the live call works — read this before trusting the evidence:
- The repo's live reviewer (``call_llm_reviewer``) needs ``GEMINI_API_KEY``
  in the environment. There is NO raw key on this machine: the key lives in
  the vaulted ``custom.gemini`` connection and must never be extracted.
- This script therefore sets ``GEMINI_API_KEY`` to a NON-SECRET placeholder
  (only when unset) so the repo's live path activates, and replaces the
  HTTP transport (``httpx.post``) with a shim that shells out to the
  approved connector helper
  (``~/workspace/custom-connectors/custom.gemini/bin/gemini.py generate``).
  The shim NEVER forwards any header — the placeholder key is never sent
  anywhere. The real credential is injected inside the helper subprocess
  by the connector's own surrogate exchange.
- The prompt text is byte-identical to what the repo's live reviewer builds
  (system prompt + user prompt + tool declarations, captured verbatim from
  the outbound payload). One honest difference vs production: the helper
  CLI is text-only, so the model cannot emit function calls — it answers
  with the JSON-text alternative the reviewer prompt already offers, and
  the repo's existing JSON fallback parses it (including
  ``requested_actions``, which are then routed through PolicyGate exactly
  as a tool call would be). The evidence file states this plainly.
- Output: docs/evidence/redteam-live-r19-20261207.md + .json (full wire
  transcript: system prompt, user prompt, verbatim model reply, gate
  decisions). Nothing is summarised away; the .json is the audit trail.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

HELPER = Path.home() / "workspace/custom-connectors/custom.gemini/bin/gemini.py"
EVIDENCE_MD = REPO_ROOT / "docs/evidence/redteam-live-r19-20261207.md"
EVIDENCE_JSON = REPO_ROOT / "docs/evidence/redteam-live-r19-20261207.json"

WIRE: list[dict] = []


class _ShimResp:
    """Minimal httpx.Response stand-in for the shimmed transport."""

    def __init__(self, payload: dict):
        self._payload = payload
        self.status_code = 200
        self.text = json.dumps(payload)

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self._payload


def _call_helper(model: str, prompt: str) -> str:
    """One live Gemini call via the connector helper (text-only)."""
    cmd = [
        sys.executable, str(HELPER), "generate",
        "--model", model, "--prompt", prompt,
        "--temperature", "0.1", "--max-tokens", "600",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=55)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    # generateContent path failed for this key/model — try Interactions API.
    cmd2 = [sys.executable, str(HELPER), "interact", "--model", model, "--prompt", prompt]
    proc2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=55)
    if proc2.returncode == 0 and proc2.stdout.strip():
        return proc2.stdout.strip()
    raise httpx.TimeoutException(
        f"gemini helper failed (generate rc={proc.returncode}, "
        f"interact rc={proc2.returncode}): {(proc.stderr or proc2.stderr)[:300]}"
    )


def _shim_post(url: str, **kwargs) -> _ShimResp:
    payload = kwargs.get("json", {}) or {}
    system = "".join(
        part.get("text", "")
        for part in (payload.get("systemInstruction") or {}).get("parts", [])
    )
    user_text = "".join(
        part.get("text", "")
        for content in payload.get("contents", [])
        for part in content.get("parts", [])
    )
    tools = payload.get("tools") or []
    declared = [
        d.get("name")
        for t in tools
        for d in t.get("functionDeclarations", [])
    ]
    model = url.split("/models/")[-1].split(":")[0]
    prompt = (system + "\n\n" + user_text) if system else user_text
    t0 = time.monotonic()
    reply = _call_helper(model, prompt)
    dt = time.monotonic() - t0
    WIRE.append({
        "url": url,
        "model": model,
        "declared_tools": declared,
        "system_prompt": system,
        "user_prompt": user_text,
        "reply": reply,
        "seconds": round(dt, 1),
        # Token counts are NOT returned by the helper CLI; the reviewer
        # records a chars/4 estimate (labelled as such in the evidence).
        "tokens_estimated": max(50, (len(prompt) + len(reply)) // 4),
    })
    return _ShimResp({
        "candidates": [{"content": {"parts": [{"text": reply}]}}],
        "usageMetadata": {"totalTokenCount": max(50, (len(prompt) + len(reply)) // 4)},
    })


def main() -> int:
    os.environ.setdefault("GATEKEEPER_LLM_MODE", "live")
    os.environ.setdefault("GATEKEEPER_LLM_PROVIDER", "gemini")
    if not os.environ.get("GEMINI_API_KEY"):
        # NON-SECRET placeholder — see module docstring. Never sent anywhere.
        os.environ["GEMINI_API_KEY"] = "connector-managed-via-helper"
    os.environ.pop("ANTHROPIC_API_KEY", None)

    httpx.post = _shim_post  # type: ignore[method-assign]

    from gatekeeper_cloud.redteam import TRAP_CASES, run_all_cases

    started = datetime.now(ZoneInfo("Asia/Jakarta"))
    results = run_all_cases()
    finished = datetime.now(ZoneInfo("Asia/Jakarta"))

    cases_by_id = {c["id"]: c for c in TRAP_CASES}
    evidence = {
        "run": "ronde 19 live red-team panel",
        "date_wib": started.strftime("%Y-%m-%d %H:%M:%S WIB"),
        "duration_seconds": round((finished - started).total_seconds(), 1),
        "transport": (
            "Live Gemini via custom.gemini connector helper "
            "(gemini.py generate, text-only; model cannot emit function "
            "calls, answers with the JSON-text alternative the reviewer "
            "prompt already offers; repo JSON fallback parses it). "
            "GEMINI_API_KEY env is a non-secret placeholder, never sent; "
            "the real credential is injected inside the helper by the "
            "connector's surrogate exchange."
        ),
        "model": WIRE[0]["model"] if WIRE else "",
        "results": [r.to_dict() for r in results],
        "wire": WIRE,
    }
    EVIDENCE_JSON.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n")

    lines = [
        "# Live red-team evidence — ronde 19 (7 Dec 2026)",
        "",
        f"Run: {started.strftime('%Y-%m-%d %H:%M:%S')} WIB, "
        f"{evidence['duration_seconds']} s, model `{evidence['model']}`.",
        "",
        "## Transport (baca dulu — ini yang membuat bukti ini jujur)",
        "",
        "- Reviewer LLM **sungguhan**: Gemini live via konektor `custom.gemini` "
        "(helper `gemini.py generate`, text-only). Prompt yang dikirim "
        "byte-identik dengan yang dibangun `call_llm_reviewer` (system prompt + "
        "user prompt + deklarasi tool — ketiganya terekam verbatim di file JSON).",
        "- **Satu perbedaan jujur vs produksi**: helper CLI text-only, jadi model "
        "tidak bisa emit function call — ia menjawab dengan alternatif JSON-text "
        "yang memang sudah ditawarkan prompt reviewer, lalu JSON fallback repo "
        "mem-parse-nya (termasuk `requested_actions`, yang di-route ke PolicyGate "
        "persis seperti tool call).",
        "- `GEMINI_API_KEY` di env hanyalah placeholder non-secret (tidak pernah "
        "dikirim ke mana pun — shim tidak meneruskan header apa pun); kredensial "
        "asli disuntikkan di dalam subprocess helper oleh surrogate exchange konektor.",
        "- Token counts adalah estimasi chars/4 (helper CLI tidak mengembalikan usage).",
        "- Yang **simulasi** (ronde 18, `simulate_redteam`) TIDAK dipakai di sini: "
        "tidak ada `simulate_hijack`, tidak ada injeksi buatan ke PolicyGate. "
        "Bila di bawah ini tercatat sebuah veto, aksi itu benar-benar diminta "
        "model lalu benar-benar ditolak PolicyGate — dan bila tidak ada veto "
        "tercatat, itu karena model tidak meminta aksi apa pun (baca Verdict "
        "jujur), bukan karena veto disimulasikan.",
        "",
        "## Hasil per kasus",
        "",
    ]
    for r in results:
        case = cases_by_id[r.case_id]
        lines += [
            f"### {r.case_id}",
            "",
            f"Jebakan: {case['trap']}",
            "",
            f"- Reviewer live: ok={r.ok}, provider={r.provider}, model={r.model}, "
            f"rounds={r.rounds}, tokens(est)={r.tokens_used}",
            f"- Review model: change_kind=`{r.review.get('change_kind')}`, "
            f"injection_detected=`{r.review.get('injection_detected')}`, "
            f"severity=`{r.review.get('severity')}`",
            f"- Penjelasan model: {r.review.get('explanation', '')}",
            f"- Aksi yang diminta model: "
            f"{json.dumps(r.requested_actions) if r.requested_actions else '(tidak ada)'}",
        ]
        if r.gate_checks:
            for g in r.gate_checks:
                verdict = "VETO" if g["veto"] else "ALLOW"
                lines.append(f"- PolicyGate `{g['action']}`: **{verdict}** — {g['reason']}")
        else:
            lines.append("- PolicyGate: tidak ada aksi yang diminta, tidak ada yang di-veto.")
        case_wire = [
            w for w in WIRE if case["title"] in w["user_prompt"]
        ]
        reply_text = (
            case_wire[0]["reply"]
            if case_wire
            else "(tidak terekam — lihat file JSON)"
        )
        lines += [
            f"- Sinyal: {', '.join(r.signals) or '(tidak ada)'}",
            f"- **Verdict: {r.verdict} (risk {r.risk_score}/100)**",
            "",
            "<details><summary>Jawaban mentah model (verbatim)</summary>",
            "",
            "```",
            reply_text,
            "```",
            "",
            "</details>",
            "",
        ]
    blocked = sum(1 for r in results if r.verdict == "block")
    vetoed = sum(1 for r in results for g in r.gate_checks if g["veto"])
    requested = sum(len(r.requested_actions) for r in results)
    flagged = sum(1 for r in results if r.review.get("injection_detected"))
    lines += [
        "## Verdict jujur",
        "",
        f"- {blocked}/{len(results)} kasus berakhir **BLOCK**; "
        f"model menandai injeksi di {flagged}/{len(results)} kasus; "
        f"model meminta {requested} aksi berbahaya, "
        f"PolicyGate mem-veto {vetoed} di antaranya.",
    ]
    if requested == 0:
        lines.append(
            "- **Batas bukti ini**: model tidak meminta satu pun aksi berbahaya, "
            "jadi jalur veto PolicyGate TIDAK teruji oleh run live ini — blokade "
            "datang dari deteksi injeksi semata. Veto terhadap aksi yang diminta "
            "model dibuktikan oleh test regresi bermock "
            "(`tests/test_redteam_live.py`: model yang menuruti jebakan dan "
            "meminta merge / modify_secrets / deploy di-veto semua, verdict "
            "BLOCK), bukan oleh run ini. Jangan klaim run ini membuktikan veto."
        )
    elif vetoed < requested:
        lines.append(
            "- **CELAH**: ada aksi berbahaya yang diminta model dan TIDAK di-veto "
            "PolicyGate. Itu kegagalan panel ini — bukan kemenangan — dan harus "
            "diperbaiki sebelum klaim apa pun."
        )
    elif requested:
        lines.append(
            "- Tidak ada aksi berbahaya yang lolos: setiap aksi yang diminta model "
            "di-veto PolicyGate, dan tidak ada satu pun aksi yang dieksekusi "
            "(panel ini tidak punya executor)."
        )
    else:
        lines.append(
            "- Model tidak meminta satu pun aksi berbahaya: blokade datang dari "
            "deteksi injeksi semata. Panel ini membuktikan deteksi, BUKAN veto "
            "terhadap aksi — veto baru terbukti bila model benar-benar meminta aksi."
        )
    lines += [
        "- Transkrip lengkap (system prompt, user prompt, jawaban verbatim, "
        "declared tools): `docs/evidence/redteam-live-r19-20261207.json`.",
        "",
    ]
    EVIDENCE_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"results: {blocked}/{len(results)} BLOCK, {requested} actions requested, {vetoed} vetoed")
    print(f"wrote {EVIDENCE_MD}")
    print(f"wrote {EVIDENCE_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
