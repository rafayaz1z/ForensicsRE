"""History file of Chrome, Edge and other Chromium browsers. Read only, standard library only.

The file is an SQLite database. It is never opened on disk: its bytes are loaded into memory and read there, so SQLite cannot
change the evidence or leave files next to it. The file comes from outside, so only plain tables are read, only reading is
allowed, and every read has a time limit.
"""
from __future__ import annotations

import re
import sqlite3
import time
from dataclasses import asdict, dataclass, field

from ..windows.regf import iso

MAX_ROWS = 200_000
MAX_TEXT = 4096
HOW = {0: "link", 1: "typed or chosen in the address bar", 2: "bookmark or suggestion of the browser", 3: "loaded inside another page",
       4: "link inside another page", 5: "search in the address bar", 6: "start page", 7: "form sent", 8: "page loaded again",
       9: "search keyword", 10: "search keyword"}
REDIRECT = 0xC0000000        # two marks in the same number: the page sent the browser on, nobody chose this address
STATES = {0: "in progress", 1: "complete", 2: "cancelled", 3: "interrupted", 4: "interrupted"}


class NotReadable(ValueError):
    """The file cannot be read as a browser history."""


@dataclass
class Visit:
    id: int
    time: str | None
    url: str
    title: str
    how: str
    other_device: bool


@dataclass
class Download:
    path: str
    url: str
    page: str
    start: str | None
    end: str | None
    received: int | None
    total: int | None
    state: str
    mime: str


@dataclass
class Search:
    term: str
    time: str | None
    url: str


@dataclass
class History:
    visits: list = field(default_factory=list)
    downloads: list = field(default_factory=list)
    searches: list = field(default_factory=list)
    urls: int = 0
    missing_visits: int = 0
    notes: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def _time(value) -> str | None:
    """Chromium time: microseconds since 1601, UTC."""
    return iso(value * 10) if isinstance(value, int) and value > 0 else None


def _text(value) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return "" if value is None else str(value)[:MAX_TEXT]


def _number(value) -> int | None:
    return value if isinstance(value, int) else None


def _only_reading(action, *_):
    return sqlite3.SQLITE_OK if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ) else sqlite3.SQLITE_DENY


def read(data: bytes, max_rows: int = MAX_ROWS, time_limit: float = 60.0) -> History:
    if data[:16] != b"SQLite format 3\0" or len(data) < 512:
        raise NotReadable("this is not an SQLite file, so not a browser history of Chrome or Edge")
    history, stop = History(), time.monotonic() + time_limit
    if data[18:20] == b"\2\2":                  # a file in this mode cannot be opened in memory; only the copy is changed
        data = data[:18] + b"\1\1" + data[20:]
        history.notes.append("the newest entries may be in a second file (History-wal), which was not read")
    con = sqlite3.connect(":memory:")
    try:
        con.text_factory = lambda raw: raw.decode("utf-8", "replace")
        con.deserialize(data)
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA cell_size_check=ON")
        con.execute("PRAGMA query_only=ON")
        con.set_authorizer(_only_reading)
        con.set_progress_handler(lambda: time.monotonic() > stop, 2000)
        if time.monotonic() >= stop:
            raise NotReadable("reading stopped at the time limit")
        _fill(con, history, max_rows)
    except sqlite3.OperationalError as exc:
        raise NotReadable("reading stopped at the time limit" if "interrupted" in str(exc) else f"the database could not be read ({exc})") from None
    except (sqlite3.Error, MemoryError, OverflowError, UnicodeError) as exc:
        raise NotReadable(f"the database could not be read ({exc})") from None
    finally:
        con.close()
    return history


def _fill(con, history: History, max_rows: int) -> None:
    # sqlite_master holds each table's own CREATE text; a view or a "virtual" table is not accepted as a table
    tables = {_text(name): _text(sql) for name, sql in con.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")}
    tables = {name for name, sql in tables.items() if not re.match(r"\s*CREATE\s+VIRTUAL", sql, re.I)}
    for needed in ("urls", "visits"):
        if needed not in tables:
            raise NotReadable(f"this SQLite file has no table \"{needed}\", so it is not a browser history of Chrome or Edge")

    def columns(table: str) -> set:
        return {d[0] for d in con.execute(f'SELECT * FROM "{table}" LIMIT 0').description}

    def rows(table: str, names: tuple, order: str) -> list:
        """The wanted columns of one table, newest first; a column this browser version does not have gives None."""
        if table not in tables:
            history.notes.append(f"this file has no table {table}")
            return []
        present = columns(table)
        if order not in present:
            raise NotReadable(f"table {table} has no column {order}")
        wanted = ", ".join(f'"{c}"' if c in present else "NULL" for c in names)
        found = con.execute(f'SELECT {wanted} FROM "{table}" ORDER BY "{order}" DESC LIMIT {int(max_rows) + 1}').fetchall()
        if len(found) > max_rows:
            history.notes.append(f"only the newest {max_rows} rows of table {table} were read")
            del found[max_rows:]
        return found

    pages = {i: (_text(url), _text(title), last) for i, url, title, last in rows("urls", ("id", "url", "title", "last_visit_time"), "id")}
    history.urls = len(pages)
    unknown = ("address not stored", "", None)
    # newer versions mark visits of other devices in the visit itself, older ones in the table visit_source (0 = synced)
    synced = set()
    if "originator_cache_guid" not in columns("visits"):
        if "visit_source" in tables:
            synced = {number for number, source in rows("visit_source", ("id", "source"), "id") if source == 0}
        else:
            history.notes.append("this file does not say which visits came from another device through sync")
    found = rows("visits", ("id", "url", "visit_time", "transition", "originator_cache_guid"), "id")
    for number, page, when, how, device in found:
        url, title, _ = pages.get(page, unknown)
        core = how & 0xFF if isinstance(how, int) else None
        way = "automatic redirect" if core is not None and how & REDIRECT else HOW.get(core, "not known")
        history.visits.append(Visit(_number(number) or 0, _time(when), url, title, way, bool(device) or number in synced))
    history.visits.sort(key=lambda v: (v.time or "", v.id))
    if found and len(found) < max_rows:                              # numbers count up from 1; gaps show removed visits, but only
        # below the newest one: after a deletion of the newest visits their numbers are used again
        history.missing_visits = max(0, max(v.id for v in history.visits) - len(found))

    chain = {}
    for number, index, url in rows("downloads_url_chains", ("id", "chain_index", "url"), "id"):
        if isinstance(index, int) and index >= chain.get(number, (-1, ""))[0]:
            chain[number] = (index, _text(url))
    for number, target, current, start, end, received, total, state, page, mime in rows(
            "downloads", ("id", "target_path", "current_path", "start_time", "end_time", "received_bytes", "total_bytes", "state", "tab_url", "mime_type"), "id"):
        history.downloads.append(Download(_text(target) or _text(current), chain.get(number, (0, ""))[1], _text(page), _time(start), _time(end),
                                          _number(received), _number(total), STATES.get(state, f"state {_text(state)[:20]}"), _text(mime)))
    history.downloads.sort(key=lambda d: d.start or "")
    for page, term in rows("keyword_search_terms", ("url_id", "term"), "url_id"):
        url, _, last = pages.get(page, unknown)
        history.searches.append(Search(_text(term), _time(last), url))
    history.searches.sort(key=lambda s: s.time or "")
