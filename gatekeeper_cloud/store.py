"""Pluggable durable RunStore — SQLite primary + optional Upstash Redis REST layer.

Provides:
  - Durable run history (`GET /api/runs`) and full run results
  - Audit event persistence alongside JSONL files
  - Cross-worker Kill Switch cancellation flags with bounded TTL eviction

Backends:
  1. SQLiteRunStore (default, zero extra dependencies; WAL mode).
     DB file lives at GATEKEEPER_DB_PATH or <GATEKEEPER_RUNS_DIR>/gatekeeper.db.
  2. UpstashRunStore (optional multi-instance serverless store enabled automatically
     when UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN are set in env).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any

import httpx

from .http import httpx_kwargs
from .messages import AgentStep, RunResult


def _runs_dir() -> str:
    return os.environ.get("GATEKEEPER_RUNS_DIR", "./runs")


def _db_path() -> str:
    explicit = os.environ.get("GATEKEEPER_DB_PATH", "").strip()
    if explicit:
        return explicit
    return os.path.join(_runs_dir(), "gatekeeper.db")


class SQLiteRunStore:
    """Thread-safe SQLite store for runs, audit events, and TTL cancel flags."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        # One persistent connection per thread (created lazily): opening a
        # new SQLite connection per trace event capped throughput at
        # ~2.6 runs/sec. PRAGMA synchronous=NORMAL keeps batch commits fast
        # while WAL mode still protects against torn writes.
        self._local = threading.local()
        parent = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(parent, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.DatabaseError:
                pass
            self._local.conn = conn
        return conn

    def _init_schema_on(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                summary_mode TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                result_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                ts TEXT NOT NULL,
                agent TEXT NOT NULL,
                event TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_run_id ON audit_events(run_id)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cancellations (
                run_id TEXT PRIMARY KEY,
                expires_at REAL NOT NULL
            )
            """
        )

    def _init_schema(self) -> None:
        with self._lock:
            with self._connect() as conn:
                self._init_schema_on(conn)

    def backend_name(self) -> str:
        return "sqlite"

    def mark_running(self, run_id: str, title: str, source: str) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO runs
                    (run_id, title, source, status, verdict, risk_score, summary_mode, duration_ms, created_at, result_json)
                    VALUES (?, ?, ?, 'running', 'running', 0, 'in-flight', 0, ?, '{}')
                    """,
                    (run_id, title, source, now),
                )

    def save_run(self, result: RunResult) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        status = "cancelled" if result.cancelled else "completed"
        payload = json.dumps(result.model_dump())
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO runs
                    (run_id, title, source, status, verdict, risk_score, summary_mode, duration_ms, created_at, result_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.run_id,
                        result.title,
                        result.source,
                        status,
                        result.verdict,
                        result.risk_score,
                        result.summary_mode,
                        result.duration_ms,
                        now,
                        payload,
                    ),
                )

    def append_event(self, run_id: str, step: AgentStep, ts: str | None = None) -> None:
        ts = ts or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO audit_events (run_id, ts, agent, event, detail) VALUES (?, ?, ?, ?, ?)",
                    (run_id, ts, step.agent, step.event, step.detail),
                )

    def get_events(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT ts, run_id, agent, event, detail FROM audit_events WHERE run_id = ? ORDER BY id ASC",
                    (run_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
        if not row:
            return None
        data = dict(row)
        try:
            data["result"] = json.loads(data.pop("result_json") or "{}")
        except Exception:
            data["result"] = {}
        return data

    def list_recent_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 100))
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT run_id, title, source, status, verdict, risk_score,
                           summary_mode, duration_ms, created_at
                    FROM runs
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def mark_cancelled(self, run_id: str, ttl_s: int = 3600) -> None:
        now = time.time()
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM cancellations WHERE expires_at <= ?", (now,))
                conn.execute(
                    "INSERT OR REPLACE INTO cancellations (run_id, expires_at) VALUES (?, ?)",
                    (run_id, now + ttl_s),
                )

    def is_cancelled(self, run_id: str) -> bool:
        now = time.time()
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT expires_at FROM cancellations WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if not row:
                    return False
                if row["expires_at"] <= now:
                    conn.execute("DELETE FROM cancellations WHERE run_id = ?", (run_id,))
                    return False
                return True

    def transition_to_cancelled(self, run_id: str) -> bool:
        """Flip a still-running row to cancelled (eager cancel on read).

        Only touches rows still marked running; returns True when a row
        flipped. The stored result payload is patched so GET /api/runs/{id}
        reports a coherent cancelled verdict instead of a stale running one.
        A worker that wakes later finishes as cancelled anyway, so the flip
        can never contradict the final outcome.
        """
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT result_json FROM runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if not row:
                    return False
                try:
                    payload = json.loads(row["result_json"] or "{}")
                except Exception:
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                payload["verdict"] = "cancelled"
                payload["status"] = "cancelled"
                cur = conn.execute(
                    "UPDATE runs SET status='cancelled', verdict='cancelled', "
                    "result_json=? WHERE run_id=? AND status='running'",
                    (json.dumps(payload), run_id),
                )
                return cur.rowcount == 1


class HybridRunStore:
    """Wraps SQLiteRunStore with optional Upstash Redis REST replication for serverless."""

    def __init__(self, sqlite_store: SQLiteRunStore) -> None:
        self.sqlite = sqlite_store
        self.upstash_url = os.environ.get("UPSTASH_REDIS_REST_URL", "").strip().rstrip("/")
        self.upstash_token = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "").strip()
        # Last monotonic time an eager-cancel check ran per run_id (throttle:
        # get_run is polled every 250 ms by SSE streams, and the cross-instance
        # cancel check is an Upstash round-trip — 1 check/s is plenty).
        self._eager_cancel_checked: dict[str, float] = {}

    @property
    def has_upstash(self) -> bool:
        return bool(self.upstash_url and self.upstash_token)

    def backend_name(self) -> str:
        return "upstash-redis+sqlite" if self.has_upstash else "sqlite"

    def _upstash_cmd(self, *args: Any) -> Any:
        if not self.has_upstash:
            return None
        try:
            resp = httpx.post(
                self.upstash_url,
                headers={
                    "Authorization": f"Bearer {self.upstash_token}",
                    "Content-Type": "application/json",
                },
                json=list(args),
                timeout=3.0,
                **httpx_kwargs(),  # explicit proxy; never trust_env (see http.py)
            )
            if resp.status_code == 200:
                return resp.json().get("result")
        except Exception:
            pass
        return None

    def mark_running(self, run_id: str, title: str, source: str) -> None:
        self.sqlite.mark_running(run_id, title, source)
        if self.has_upstash:
            rec = json.dumps({
                "run_id": run_id,
                "title": title,
                "source": source,
                "status": "running",
                "verdict": "running",
                "risk_score": 0,
                "summary_mode": "in-flight",
                "duration_ms": 0,
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
            self._upstash_cmd("SETEX", f"gk:run:{run_id}", 86400, rec)

    def save_run(self, result: RunResult) -> None:
        self.sqlite.save_run(result)
        if self.has_upstash:
            now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            status = "cancelled" if result.cancelled else "completed"
            full = json.dumps({
                "run_id": result.run_id,
                "title": result.title,
                "source": result.source,
                "status": status,
                "verdict": result.verdict,
                "risk_score": result.risk_score,
                "summary_mode": result.summary_mode,
                "duration_ms": result.duration_ms,
                "created_at": now,
                "result": result.model_dump(),
            })
            summary = json.dumps({
                "run_id": result.run_id,
                "title": result.title,
                "source": result.source,
                "status": status,
                "verdict": result.verdict,
                "risk_score": result.risk_score,
                "summary_mode": result.summary_mode,
                "duration_ms": result.duration_ms,
                "created_at": now,
            })
            self._upstash_cmd("SETEX", f"gk:run:{result.run_id}", 86400, full)
            self._upstash_cmd("LPUSH", "gk:recent", summary)
            self._upstash_cmd("LTRIM", "gk:recent", 0, 49)

    def append_event(self, run_id: str, step: AgentStep, ts: str | None = None) -> None:
        ts = ts or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.sqlite.append_event(run_id, step, ts=ts)
        if self.has_upstash:
            line = json.dumps({
                "ts": ts,
                "run_id": run_id,
                "agent": step.agent,
                "event": step.event,
                "detail": step.detail,
            })
            self._upstash_cmd("RPUSH", f"gk:events:{run_id}", line)
            self._upstash_cmd("EXPIRE", f"gk:events:{run_id}", 86400)

    def get_events(self, run_id: str) -> list[dict[str, Any]]:
        local = self.sqlite.get_events(run_id)
        if local:
            return local
        if self.has_upstash:
            raw = self._upstash_cmd("LRANGE", f"gk:events:{run_id}", 0, -1)
            if isinstance(raw, list) and raw:
                return [json.loads(x) for x in raw]
        return []

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        local = self.sqlite.get_run(run_id)
        if local:
            rec = local
        elif self.has_upstash:
            raw = self._upstash_cmd("GET", f"gk:run:{run_id}")
            if isinstance(raw, str) and raw:
                try:
                    rec = json.loads(raw)
                except Exception:
                    return None
            else:
                return None
        else:
            return None
        # Eager cancel (Argon round-5 deduction): on Vercel serverless the
        # background worker thread only advances while a request keeps the
        # lambda warm, so a headless REST poller saw "running" for ~13-14 s
        # after cancelling. If the kill switch is set, flip the record to
        # cancelled on read — the worker finishes as cancelled anyway when
        # it wakes, so the flip can never contradict the final outcome.
        # The local SQLite cancel flag is checked on EVERY read (cheap); the
        # cross-instance Upstash flag is checked at most once per second
        # per run (get_run is polled every 250 ms by SSE streams).
        if rec.get("status") == "running":
            cancelled = False
            try:
                cancelled = self.sqlite.is_cancelled(run_id)
            except Exception:
                cancelled = False
            if not cancelled and self.has_upstash:
                now = time.monotonic()
                last = self._eager_cancel_checked.get(run_id, 0.0)
                if now - last >= 1.0:
                    self._eager_cancel_checked[run_id] = now
                    if len(self._eager_cancel_checked) > 1000:
                        self._eager_cancel_checked.clear()
                        self._eager_cancel_checked[run_id] = now
                    try:
                        cancelled = self._upstash_cmd("GET", f"gk:cancel:{run_id}") == "1"
                    except Exception:
                        cancelled = False
            if cancelled:
                self._eager_cancel(run_id, rec)
                rec = dict(rec)
                rec["status"] = "cancelled"
                res = rec.get("result")
                if isinstance(res, dict):
                    res = dict(res)
                    res["verdict"] = "cancelled"
                    rec["result"] = res
        return rec

    def _eager_cancel(self, run_id: str, rec: dict[str, Any]) -> None:
        """Persist an eager running -> cancelled flip (both backends + audit)."""
        try:
            self.sqlite.transition_to_cancelled(run_id)
        except Exception:
            pass
        if self.has_upstash:
            try:
                updated = dict(rec)
                updated["status"] = "cancelled"
                updated["verdict"] = "cancelled"
                res = updated.get("result")
                if isinstance(res, dict):
                    res = dict(res)
                    res["verdict"] = "cancelled"
                    updated["result"] = res
                self._upstash_cmd("SETEX", f"gk:run:{run_id}", 86400, json.dumps(updated))
            except Exception:
                pass
        try:
            self.append_event(run_id, AgentStep(
                agent="orchestrator",
                event="cancelled_eager",
                detail="kill switch observed on read; status flipped running->cancelled without waiting for worker thread",
            ))
        except Exception:
            pass

    def list_recent_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        if self.has_upstash:
            raw = self._upstash_cmd("LRANGE", "gk:recent", 0, max(0, limit - 1))
            if isinstance(raw, list) and raw:
                out = []
                for item in raw:
                    try:
                        out.append(json.loads(item))
                    except Exception:
                        pass
                if out:
                    return out
        return self.sqlite.list_recent_runs(limit=limit)

    def mark_cancelled(self, run_id: str, ttl_s: int = 3600) -> None:
        self.sqlite.mark_cancelled(run_id, ttl_s=ttl_s)
        if self.has_upstash:
            self._upstash_cmd("SETEX", f"gk:cancel:{run_id}", ttl_s, "1")

    def is_cancelled(self, run_id: str) -> bool:
        if self.sqlite.is_cancelled(run_id):
            return True
        if self.has_upstash:
            val = self._upstash_cmd("GET", f"gk:cancel:{run_id}")
            if val == "1":
                return True
        return False


_STORE_LOCK = threading.Lock()
_STORE_CACHE: dict[str, HybridRunStore] = {}


def get_store() -> HybridRunStore:
    """Return a cached store keyed by current DB path + Upstash URL (hermetic in tests)."""
    db = os.path.abspath(_db_path())
    up = os.environ.get("UPSTASH_REDIS_REST_URL", "").strip()
    cache_key = f"{db}|{up}"
    with _STORE_LOCK:
        store = _STORE_CACHE.get(cache_key)
        if store is None:
            store = HybridRunStore(SQLiteRunStore(db))
            _STORE_CACHE[cache_key] = store
        return store
