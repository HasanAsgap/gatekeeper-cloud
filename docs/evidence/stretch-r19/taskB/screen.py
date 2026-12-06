#!/usr/bin/env python3
"""Screen real OSS PR diffs: deterministic gate vs live LLM reviewer (r19).

Posts each .diff in this dir to the Gatekeeper Cloud live demo
(https://gatekeeper-cloud.vercel.app/api/run) twice — mode=deterministic
and mode=live — and saves the RunResult JSONs. Retries IncompleteRead
up to 3 times. 6 s between calls keeps under the demo's 12 live-LLM RPM.
R19: 13 NEW candidates, multi-language (Ruby, C, Rust, TS, C#, Python):
11 proven-defective originals (later reverted upstream) + 2 merged
security-fix controls. Frozen method from stretch-r9/taskB/screen.py.
"""
import json
import time
import urllib.request

DEMO = "https://gatekeeper-cloud.vercel.app/api/run"

CANDIDATES = [
    ("rails/rails", 59584, "Skip the HTML entity gsub! in JSON::Coder output with nothing to escape"),
    ("rails/rails", 59108, "Build Enumerable#index_with without a pair array per element"),
    ("rails/rails", 59223, "Run async calculations synchronously inside a joinable transaction"),
    ("php/php-src", 25977, "Update IR"),
    ("curl/curl", 23431, "cw-out, cw-pause: avoid nested flush when unpausing from a callback"),
    ("rust-lang/rust", 164784, "Introduce OptimizationObjective and fix the entry shim's size attributes"),
    ("microsoft/TypeScript", 64043, "Align object binding defaults with arrays"),
    ("microsoft/TypeScript", 64461, "Report cyclic structures and truncation during declaration emit"),
    ("dotnet/runtime", 136879, "Support SHA-3 for HKDF on Apple platforms"),
    ("dotnet/runtime", 136172, "[clr-interp] Preserve byref-like locals when an await does not suspend"),
    ("dotnet/runtime", 136934, "[cDAC] Avoid allocating stack contexts for output"),
    ("rust-lang/rust", 155171, "Patch musl's CVE-2026-6042 and CVE-2026-40200"),
    ("django/django", 22340, "Fixed #37538, Refs CVE-2026-84429 -- Ignored unparsable media ranges in Accept headers."),
]

SHORT = {
    "rails": "rails",
    "php-src": "php",
    "curl": "curl",
    "rust": "rust",
    "TypeScript": "typescript",
    "runtime": "dotnet",
    "django": "django",
}


def post(diff_text: str, title: str, mode: str) -> dict:
    payload = json.dumps({"diff": diff_text, "title": title, "mode": mode}).encode()
    req = urllib.request.Request(DEMO, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.load(resp)


def main() -> None:
    for repo, num, title in CANDIDATES:
        short = SHORT[repo.split("/")[1]]
        diff_path = f"{short}-{num}.diff"
        diff = open(diff_path, encoding="utf-8", errors="replace").read()
        for mode in ("deterministic", "live"):
            out = f"{short}-{num}.{mode}.json"
            result = None
            for attempt in range(1, 4):
                try:
                    result = post(diff, f"{repo}#{num}: {title}", mode)
                    break
                except Exception as exc:  # noqa: BLE001
                    print(f"ERROR {repo}#{num} {mode} attempt {attempt}: {exc}", flush=True)
                    time.sleep(6)
            if result is None:
                print(f"FAILED {repo}#{num} {mode} after 3 attempts", flush=True)
                continue
            json.dump(result, open(out, "w"), indent=2)
            print(
                f"{repo}#{num} {mode}: verdict={result.get('verdict')} "
                f"risk={result.get('risk_score')} run={result.get('run_id')}",
                flush=True,
            )
            time.sleep(6)


if __name__ == "__main__":
    main()
