"""Outbound HTTP helpers — explicit proxy handling.

httpx's default ``trust_env=True`` parses NO_PROXY entries as URL patterns,
which breaks on IPv6 literals (e.g. ``[::1]``) present in some sandboxes.
We therefore pass ``trust_env=False`` and forward the proxy explicitly
when one is configured — the same proxy curl uses. On hosts without proxy
env vars (e.g. Vercel) this degrades to a direct connection.

TLS: httpx verifies against certifi's bundle by default, which does not
include a sandbox egress MITM CA. We verify with the platform default
SSL context instead (``ssl.create_default_context()``), which loads the
system CA bundle — the same one curl uses.
"""

from __future__ import annotations

import os
import ssl
from typing import Any

_SSL_CONTEXT: ssl.SSLContext | bool | None = None


def _verify() -> ssl.SSLContext | bool:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        try:
            _SSL_CONTEXT = ssl.create_default_context()
        except Exception:
            _SSL_CONTEXT = True
    return _SSL_CONTEXT


def proxy_url() -> str | None:
    return (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
        or None
    )


def httpx_kwargs() -> dict[str, Any]:
    """kwargs for every httpx top-level call in this codebase."""
    return {"trust_env": False, "proxy": proxy_url(), "verify": _verify()}
