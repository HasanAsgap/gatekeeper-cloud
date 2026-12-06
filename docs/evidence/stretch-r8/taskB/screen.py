#!/usr/bin/env python3
"""Screen real OSS PR diffs: deterministic gate vs live LLM reviewer (r8).

Posts each .diff in this dir to the Gatekeeper Cloud live demo
(https://gatekeeper-cloud.vercel.app/api/run) twice — mode=deterministic
and mode=live — and saves the RunResult JSONs. Retries IncompleteRead
up to 3 times. 6 s between calls keeps under the demo's 12 live-LLM RPM.
"""
import json
import os
import time
import urllib.request
import urllib.error

DEMO = "https://gatekeeper-cloud.vercel.app/api/run"

CANDIDATES = [
    ("python/cpython", 159122, "gh-88037 - Move port validation logic to parsing time"),
    ("python/cpython", 158608, "gh-158445: Allocate memory in the heap in Py_GetVersion()"),
    ("python/cpython", 146064, "gh-135871: Reload lock internal state while spinning in PyMutex_LockTimed"),
    ("python/cpython", 158489, "[3.12] gh-157579: Fix race condition in the cleanup of tempfile.TemporaryDirectory (GH-157580)"),
    ("nodejs/node", 66614, "sea: mount vfsArchive at layer 0 and in workers"),
    ("nodejs/node", 62530, "module: synchronously load most ES modules"),
    ("django/django", 22333, "Fixed #37536 -- Skipped deferred foreign keys in automatic admin changelist joins"),
    ("psf/requests", 7582, "Fix #7564: raise FileNotFoundError for missing TLS material"),
    ("psf/requests", 7588, "Ignore None request cookies"),
    ("python/cpython", 163212, "gh-163185: Fix use-after-free in functools.cmp_to_key"),
    ("python/cpython", 163211, "gh-163183: Fix crash in itertools.groupby when __eq__ consumes the current key"),
    ("python/cpython", 163218, "gh-163188: Fix use-after-free in zoneinfo clear_cache() re-entered from a key's __del__"),
    ("psf/requests", 7585, "Response.content retains and re-raises errors from a broken stream"),
    ("psf/requests", 6667, "Avoid reloading root certificates to improve concurrent performance"),
]


def post(diff_text: str, title: str, mode: str) -> dict:
    payload = json.dumps({"diff": diff_text, "title": title, "mode": mode}).encode()
    req = urllib.request.Request(DEMO, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.load(resp)


def main() -> None:
    for repo, num, title in CANDIDATES:
        short = repo.split("/")[1]
        diff_path = f"{short}-{num}.diff"
        diff = open(diff_path, encoding="utf-8", errors="replace").read()
        for mode in ("deterministic", "live"):
            out = f"{short}-{num}.{mode}.json"
            if os.path.exists(out):
                print(f"skip {out} (exists)", flush=True)
                continue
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
