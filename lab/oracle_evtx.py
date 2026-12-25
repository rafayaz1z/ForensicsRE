"""Lab only: compare our event log reader with other readers, event by event (element names, attributes, texts).
  Ubuntu VM: python3 oracle_evtx.py python-evtx LOG > a.xml        (python3-evtx)
             evtxexport -f xml LOG > b.xml                          (libevtx-utils)
  Windows:   powershell -File lab/oracle_evtx.ps1 COPY_OF_LOG c.xml (Get-WinEvent)
  compare:   py -3.14 lab/oracle_evtx.py compare LOG a.xml
Answer keys only, never part of the product."""
import base64
import pathlib
import re
import sys
import xml.etree.ElementTree as ET


def other(file):
    import Evtx.Evtx as e
    with e.Evtx(file) as log:
        for record in log.records():
            try:
                print(record.xml().replace("\r", "&#13;"))
            except Exception as exc:
                print(f"<!-- failed {record.record_num()} {type(exc).__name__} -->")


def norm(text):
    text = re.sub(r"\s+", " ", (text or "").replace("\0", "")).strip()
    if re.fullmatch(r"0x[0-9a-fA-F]+", text):      # libevtx and python-evtx pad with zeros, Windows does not
        return hex(int(text, 16))
    time = re.fullmatch(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?(?:Z|\+00:00)?", text)
    if time:                                       # python-evtx keeps 6 digits, others 7 or 9
        return f"{time[1]}T{time[2]}.{(time[3] or '').ljust(6, '0')[:6]}"
    return text.lower()


def flat(name, attrs, text, children, path=""):
    """Lines 'path @name=value' and 'path =text'; empty texts and attributes and namespaces are left out."""
    path += "/" + name.split("}")[-1]
    out = [f"{path} @{k.split('}')[-1]}={norm(v)}" for k, v in attrs.items() if norm(v) and k != "xmlns" and not k.startswith("xmlns:")]
    if norm(text):
        out.append(f"{path} ={norm(text)}")
    for child in children:
        out += child(path)
    return out


def theirs(node, path=""):
    text = (node.text or "") + "".join(c.tail or "" for c in node)
    if node.tag.endswith("Binary") and not re.fullmatch(r"[0-9A-Fa-f\s]*", text):
        text = base64.b64decode(text).hex()         # python-evtx
    return flat(node.tag, node.attrib, text, [lambda p, c=c: theirs(c, p) for c in node], path)


def ours(node, path=""):
    return flat(node.name, node.attrs, node.text(), [lambda p, c=c: ours(c, p) for c in node.elements()], path)


def short_times(lines):
    """python-evtx rounds times through a float; compare them to 10 microseconds, rounded."""
    return [re.sub(r"(?<=T\d\d:\d\d:)(\d\d\.\d{6})$", lambda m: f"{float(m[1]):.4f}", x) for x in lines]


def python_evtx(lines):
    """python-evtx prints a list as one text with <string> marks (binary data as base64: see theirs)."""
    out = []
    for x in lines:
        path, _, text = x.partition(" =")
        items = re.findall(r"<string>(.*?)</string>", text)
        out += [f"{path} ={i.strip()}" for i in items if i.strip()] if items else [x]
    return short_times(out)


def compare(log, xml):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    from forensicsre.engines.windows import evtx
    mine = evtx.read(pathlib.Path(log).read_bytes(), keep_tree=True)
    raw = pathlib.Path(xml).read_bytes()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    key, failed = {}, text.count("<!-- failed")
    for part in re.findall(r"<Event[ >].*?</Event>", text, re.S):
        part = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", part)
        try:
            root = ET.fromstring(part)
        except ET.ParseError:
            failed += 1
            continue
        lines = theirs(root)
        if "python-evtx" in xml:
            lines = python_evtx(lines)
        number = next((x.split("=", 1)[1] for x in lines if x.startswith("/Event/System/EventRecordID =")), None)
        key[int(number)] = sorted(lines)
    same, different = 0, []
    for e in mine.events:
        a = ours(e.tree) if e.tree else []
        a = sorted(short_times(a) if "python-evtx" in xml else a)
        if e.record in key and a == key[e.record]:
            same += 1
        elif e.record in key:
            different.append((e.record, sorted(set(a or []) - set(key[e.record])), sorted(set(key[e.record]) - set(a or []))))
    numbers = {e.record for e in mine.events}
    print(f"{pathlib.Path(log).name} against {pathlib.Path(xml).name}: ours {len(mine.events)} events ({mine.unreadable} unreadable), "
          f"theirs {len(key)} ({failed} failed there); equal {same}, different {len(different)}, "
          f"only ours {len(numbers - set(key))}, only theirs {len(set(key) - numbers)}; notes {mine.notes}; missing {mine.missing[:5]}")
    for number, a, b in different[:6]:
        print(f"  record {number}\n    ours:   {str(a)[:400]}\n    theirs: {str(b)[:400]}")


if __name__ == "__main__":
    if sys.argv[1] == "compare":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        compare(*sys.argv[2:4])
    else:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        other(sys.argv[2])
