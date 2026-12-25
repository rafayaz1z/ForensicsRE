"""Lab only: compare our browser history reader with the sqlite3 command-line program, row by row.
  Ubuntu VM: bash oracle_history.sh FOLDER_WITH_History        (writes visits.json, downloads.json, terms.json)
  compare:   py -3.14 lab/oracle_history.py HISTORY FOLDER_WITH_JSON
The program is another reader of the rows with its own queries, but it uses the same SQLite library; the owner's notes are
the independent part of the check. Never part of the product."""
import datetime
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from forensicsre.engines.web import chromium  # noqa: E402

CORE = {0: "link", 1: "typed or chosen in the address bar", 5: "search in the address bar", 6: "start page", 8: "page loaded again"}


def when(value):
    return (datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=value)).replace(microsecond=0).isoformat() if value else None


def way(number):
    return "automatic redirect" if (number >> 30) & 3 else CORE.get(number % 256, "?")


def main(file, folder):
    mine = chromium.read(pathlib.Path(file).read_bytes())
    rows = {n: json.loads(pathlib.Path(folder, f"{n}.json").read_text(encoding="utf-8") or "[]") for n in ("visits", "downloads", "terms")}
    pairs = {
        "visits": ([(v.id, v.time, v.url, v.title, v.how) for v in mine.visits],
                   [(r["id"], when(r["visit_time"]), r["url"], r["title"] or "", way(r["transition"])) for r in rows["visits"]]),
        "downloads": ([(d.path, d.url, d.page, d.start, d.end, d.received, d.total, d.state, d.mime) for d in mine.downloads],
                      [(r["target_path"], r["url"], r["tab_url"], when(r["start_time"]), when(r["end_time"]), r["received_bytes"], r["total_bytes"],
                        {1: "complete", 2: "cancelled"}.get(r["state"], "?"), r["mime_type"]) for r in rows["downloads"]]),
        "terms": ([(s.term, s.url) for s in mine.searches], [(r["term"], r["url"]) for r in rows["terms"]]),
    }
    for name, (a, b) in pairs.items():
        print(f"{name}: ours {len(a)}, sqlite3 {len(b)}, equal {len(set(a) & set(b))}")
        for row in sorted(set(a) ^ set(b), key=str)[:6]:
            print("   differs:", str(row)[:300])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main(*sys.argv[1:3])
