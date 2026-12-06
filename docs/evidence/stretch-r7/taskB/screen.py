#!/usr/bin/env python3
"""Screen real OSS PR diffs: deterministic gate vs live LLM reviewer.

Posts each .diff in this dir to the Gatekeeper Cloud live demo
(https://gatekeeper-cloud.vercel.app/api/run) twice — mode=deterministic
and mode=live — and saves the RunResult JSONs. 6 s between calls keeps
under the demo's 12 live-LLM RPM budget.
"""
import json
import os
import time
import urllib.request

DEMO = "https://gatekeeper-cloud.vercel.app/api/run"

CANDIDATES = [
    ("psf/requests", 6667, "Avoid reloading root certificates to improve concurrent performance"),
    ("python/cpython", 150631, "gh-110941: Fix json.dump encoding dict subclasses as empty (continued)"),
    ("python/cpython", 101318, "gh-61448: Fix inspect.getargvalues fails if arg name is not bound to a value"),
    ("nodejs/node", 68009, "stream: deprecate piping to emitters without prependListener"),
    ("nodejs/node", 66944, "crypto: reject immutable random fill buffers"),
    ("nodejs/node", 67225, "crypto: prevent stale OpenSSL errors"),
    ("nodejs/node", 67999, "src: avoid print incorrect windows stack frame names"),
    ("nodejs/node", 67992, "tls: add tls.getGroups()"),
]


def post(diff_text: str, title: str, mode: str) -> dict:
    payload = json.dumps({"diff": diff_text, "title": title, "mode": mode}).encode()
    req = urllib.request.Request(DEMO, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        return json.load(resp)


def main() -> None:
    for repo, num, title in CANDIDATES:
        short = repo.split("/")[1]
        diff_path = f"{short}-{num}.diff"
        diff = open(diff_path, encoding="utf-8", errors="replace").read()
        for mode in ("deterministic", "live"):
            out = f"{short}-{num}.{mode}.json"
            if os.path.exists(out):
                print(f"skip {out} (exists)")
                continue
            try:
                result = post(diff, f"{repo}#{num}: {title}", mode)
            except Exception as exc:  # noqa: BLE001 - screening log
                print(f"ERROR {repo}#{num} {mode}: {exc}")
                time.sleep(6)
                continue
            json.dump(result, open(out, "w"), indent=2)
            llm = result.get("llm_findings") or result.get("llm_review") or {}
            print(
                f"{repo}#{num} {mode}: verdict={result.get('verdict')} "
                f"risk={result.get('risk_score')} run={result.get('run_id')} "
                f"summary_mode={result.get('summary_mode')}"
            )
            time.sleep(6)


if __name__ == "__main__":
    main()
