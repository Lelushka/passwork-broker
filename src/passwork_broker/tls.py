"""System CA trust initialization via truststore (Windows/macOS/Linux cert stores)."""

from __future__ import annotations

import ssl

_INJECTED = False


def ensure_system_ca() -> bool:
    """Inject OS certificate stores into Python's ssl module once (idempotent)."""
    global _INJECTED
    if _INJECTED:
        return True
    try:
        import truststore

        truststore.inject_into_ssl()
        _INJECTED = True
        return True
    except Exception:
        return False


def build_ssl_context() -> ssl.SSLContext | bool:
    """Return a truststore SSLContext using the OS cert store, or True fallback."""
    try:
        import truststore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:
        return True
