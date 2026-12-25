"""GUI v2, the workbench, under /<key>/v2/ of `run.py serve --gui` (branch gui2-01 and later). GUI v1 stays as it is.

The server (web/gui.py) has already checked the key, the Host, and for every POST the Origin, the session cookie and the
CSRF token. Here the rest of the path is split into parts; an empty part (except one final slash), "." and ".." give
404. Each screen lives in its own module and registers its routes in GET / POST: {(parts pattern): function}.
Every action calls the same Python function as run.py (cli.run_args, through the jobs of web/gui_jobs.py).
"""
from __future__ import annotations

import re

from ..gui import Ctx, Refused
from . import layout

GET = []        # (compiled regex over "/".join(parts) + ("/" if trailing slash), function(ctx, match) -> result)
POST = []


def route(method, pattern):
    def deco(fn):
        (GET if method == "GET" else POST).append((re.compile(pattern), fn))
        return fn
    return deco


def split(rest):
    """The checked path after v2/, or None: parts of letters, numbers, _ . - only, never "" (but one final "/"), "." or ".."."""
    if rest is None:
        rest = ""
    if rest.startswith("/") or "//" in rest:
        return None
    body = rest[:-1] if rest.endswith("/") else rest
    parts = body.split("/") if body else []
    if any(p in ("", ".", "..") for p in parts):
        return None
    return "/".join(parts) + ("/" if rest.endswith("/") and parts else "")


_loaded = False


def _load():
    global _loaded
    if _loaded:
        return
    _loaded = True
    import importlib
    for mod in ("start", "jobs", "source", "workbench", "programs", "vuln", "assistant", "home", "tools"):
        try:
            importlib.import_module(f"{__name__}.{mod}")
        except ModuleNotFoundError as exc:
            if exc.name != f"{__name__}.{mod}":
                raise


def handle(gui, rest, session, query, fields, method):
    _load()
    path = split(rest)
    if path is None:
        return None
    ctx = Ctx(gui, session, query=query)
    ctx.fields = fields
    for rx, fn in (POST if method == "POST" else GET):
        m = rx.fullmatch(path)
        if m:
            try:
                return fn(ctx, m)
            except Refused as exc:
                if path.startswith("api/") or (query.get("fmt") or [""])[0] == "json" or \
                        ((fields or {}).get("fmt") or [""])[0] == "json":
                    return layout.as_json({"error": str(exc), "done": False}, 400)
                return layout.refused_page(ctx, str(exc), case=getattr(ctx, "case", None))
    return None
