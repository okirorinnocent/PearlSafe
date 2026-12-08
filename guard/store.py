"""Pick the storage backend: Supabase when configured (Vercel), SQLite otherwise (local use)."""
from __future__ import annotations

import os


def remote_configured() -> bool:
    return bool(os.environ.get("SUPABASE_URL") and os.environ.get("SUPABASE_SERVICE_KEY"))


def get_store(require_remote: bool = False):
    if remote_configured():
        from . import store_supabase
        return store_supabase
    if require_remote:
        raise RuntimeError("Supabase is not configured: set SUPABASE_URL and SUPABASE_SERVICE_KEY.")
    from . import storage
    return storage
