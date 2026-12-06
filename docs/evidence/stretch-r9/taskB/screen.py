#!/usr/bin/env python3
"""Screen real OSS PR diffs: deterministic gate vs live LLM reviewer (r9).

Posts each .diff in this dir to the Gatekeeper Cloud live demo
(https://gatekeeper-cloud.vercel.app/api/run) twice — mode=deterministic
and mode=live — and saves the RunResult JSONs. Retries IncompleteRead
up to 3 times. 6 s between calls keeps under the demo's 12 live-LLM RPM.
R9: re-run of the 6 known-reverted PRs + control #6667 (r8 set, now
against the fixed reviewer: 30k diff cap, syntax FP fixes) + 6 NEW
candidates (2 newly found reverted originals + 4 security/crash fixes).
"""
import json
import time
import urllib.request

DEMO = "https://gatekeeper-cloud.vercel.app/api/run"

CANDIDATES = [
    ("python/cpython", 159122, "gh-88037 - Move port validation logic to parsing time"),
    ("python/cpython", 158608, "gh-158445: Allocate memory in the heap in Py_GetVersion()"),
    ("python/cpython", 146064, "gh-135871: Reload lock internal state while spinning in PyMutex_LockTimed"),
    ("nodejs/node", 66614, "sea: mount vfsArchive at layer 0 and in workers"),
    ("nodejs/node", 62530, "module: synchronously load most ES modules"),
    ("django/django", 22333, "Fixed #37536 -- Skipped deferred foreign keys in automatic admin changelist joins"),
    ("psf/requests", 6667, "Avoid reloading root certificates to improve concurrent performance"),
    ("nodejs/node", 66459, "deps,lib,tools: remove jitless and lite modes"),
    ("django/django", 22332, "Fixed #37531 -- Preserved ordering of sliced querysets in model formsets."),
    ("python/cpython", 160298, "gh-160297: Fix tarfile setting attributes through a hard link fallback"),
    ("python/cpython", 160301, "gh-160300: Reject cookies with a negative version in http.cookiejar"),
    ("python/cpython", 158504, "gh-156293: Use-after-free for server-side SSLContext with sni_callback"),
    ("python/cpython", 161793, "gh-161792: Fix crashes in the callable iterator"),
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
