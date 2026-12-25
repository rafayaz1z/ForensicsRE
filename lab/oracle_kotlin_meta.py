"""LAB ONLY (reva-final-07, G67), in the Ubuntu VM: Kotlin's notes in apps and .jar files against JetBrains' own library kotlin-metadata-jvm.
    python3 lab/oracle_kotlin_meta.py FOLDER_WITH_kotlin-metadata-jvm_AND_kotlin-stdlib FILE...      (.apk, .dex, .jar)"""
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import dex, java, kotlin_meta  # noqa: E402

READER = r"""
import kotlin.metadata.*; import kotlin.metadata.jvm.*; import java.util.*; import java.nio.file.*;
public class Read {
  static String type(KmType t) { if (t == null) return "?"; StringBuilder s = new StringBuilder(); KmClassifier c = t.getClassifier();
    if (c instanceof KmClassifier.Class k) s.append(k.getName()); else if (c instanceof KmClassifier.TypeAlias a) s.append(a.getName()); else s.append("T" + ((KmClassifier.TypeParameter) c).getId());
    if (!t.getArguments().isEmpty()) { List<String> p = new ArrayList<>(); for (KmTypeProjection a : t.getArguments()) p.add(a.getType() == null ? "*" : (a.getVariance() == KmVariance.IN ? "in " : a.getVariance() == KmVariance.OUT ? "out " : "") + type(a.getType())); s.append("<" + String.join(", ", p) + ">"); }
    if (Attributes.isNullable(t)) s.append("?"); return s.toString().replace('/', '.'); }
  static String params(List<KmValueParameter> l) { List<String> p = new ArrayList<>(); for (KmValueParameter v : l) p.add((v.getVarargElementType() != null ? "vararg " : "") + v.getName() + ": " + type(v.getVarargElementType() != null ? v.getVarargElementType() : v.getType()) + (Attributes.getDeclaresDefaultValue(v) ? " = ..." : "")); return String.join(", ", p); }
  static void fun(KmFunction f, List<String> o) { o.add("fun " + (f.getReceiverParameterType() != null ? type(f.getReceiverParameterType()) + "." : "") + f.getName() + "(" + params(f.getValueParameters()) + "): " + type(f.getReturnType()) + (Attributes.isSuspend(f) ? " suspend" : "")); }
  static void prop(KmProperty f, List<String> o) { o.add((Attributes.isVar(f) ? "var " : "val ") + (f.getReceiverParameterType() != null ? type(f.getReceiverParameterType()) + "." : "") + f.getName() + ": " + type(f.getReturnType())); }
  static String un(String h) { byte[] b = new byte[h.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16); return new String(b, java.nio.charset.StandardCharsets.UTF_16BE); }
  static String[] row(String s) { if (s.isEmpty()) return new String[0]; String[] a = s.substring(1).split(",", -1); for (int i = 0; i < a.length; i++) a[i] = un(a[i]); return a; }
  public static void main(String[] a) throws Exception { StringBuilder all = new StringBuilder();
    for (String line : Files.readAllLines(Path.of(a[0]))) { String[] p = line.split("\t", -1); List<String> o = new ArrayList<>();
      try { int[] mv = Arrays.stream(p[1].split("\\.")).mapToInt(Integer::parseInt).toArray();
        kotlin.Metadata m = JvmMetadataUtil.Metadata(Integer.parseInt(p[0]), mv, row(p[2]), row(p[3]), un(p[4]), null, null);
        KotlinClassMetadata k = KotlinClassMetadata.readLenient(m);
        if (k instanceof KotlinClassMetadata.Class c) { KmClass x = c.getKmClass(); o.add("class " + x.getName().replace('/', '.') + (Attributes.isData(x) ? " data" : "") + " " + Attributes.getModality(x) + " " + Attributes.getVisibility(x) + " " + Attributes.getKind(x));
          for (KmType t : x.getSupertypes()) o.add("above " + type(t)); for (KmConstructor t : x.getConstructors()) o.add("constructor(" + params(t.getValueParameters()) + ")"); for (String e : x.getEnumEntries()) o.add("entry " + e);
          for (KmFunction f : x.getFunctions()) fun(f, o); for (KmProperty f : x.getProperties()) prop(f, o); }
        else if (k instanceof KotlinClassMetadata.FileFacade c) { o.add("file"); for (KmFunction f : c.getKmPackage().getFunctions()) fun(f, o); for (KmProperty f : c.getKmPackage().getProperties()) prop(f, o); }
        else if (k instanceof KotlinClassMetadata.MultiFileClassPart c) { o.add("file"); for (KmFunction f : c.getKmPackage().getFunctions()) fun(f, o); for (KmProperty f : c.getKmPackage().getProperties()) prop(f, o); }
        else if (k instanceof KotlinClassMetadata.MultiFileClassFacade c) o.add("file");
        else if (k instanceof KotlinClassMetadata.SyntheticClass c && c.getKmLambda() != null) { o.add("lambda"); fun(c.getKmLambda().getFunction(), o); }
        else o.add("nothing");
      } catch (Throwable e) { o.clear(); o.add("ERROR " + e); }
      all.append(String.join("\u0001", o)).append("\n"); }
    Files.writeString(Path.of(a[1]), all.toString()); } }
"""


def ours(notes):
    try:
        one = kotlin_meta.read(notes)
    except kotlin_meta.DAMAGE as exc:
        return [f"ERROR {type(exc).__name__}"]
    if one is None:
        return ["nothing"]
    par = lambda rows: ", ".join(("vararg " if p["vararg"] else "") + f"{p['name']}: {p['type']}" + " = ..." * p["default"] for p in rows)  # noqa: E731
    out = [one["kind"]] if one["kind"] in ("file", "lambda") else [f"class {one['name']}" + " data" * ("data " in one["words"])]
    out += [f"above {x}" for x in one["above"]] + [f"constructor({par(c)})" for c in one["constructors"]] + [f"entry {e}" for e in one["entries"]]
    out += ["fun " + (f"{f['receiver']}." if f["receiver"] else "") + f"{f['name']}({par(f['parameters'])}): {f['type']}" + " suspend" * f["suspend"] for f in one["functions"]]
    return out + [("var " if p["var"] else "val ") + (f"{p['receiver']}." if p["receiver"] else "") + f"{p['name']}: {p['type']}" for p in one["properties"]]


import re  # noqa: E402
rows, hexed = [], lambda t: t.encode("utf-16-be", "surrogatepass").hex()  # noqa: E731
for path in sys.argv[2:]:
    data = Path(path).read_bytes()
    if data[:4] == b"dex\n" or dex.is_apk(data):
        rows += [(Path(path).name, *x) for _, d in dex.open_file(data)["files"] for x in kotlin_meta.of_dex(d)]
    else:
        rows += [(Path(path).name, *x) for _, c in java.open_file(data)["classes"] if (x := kotlin_meta.of_java(c))]
work = Path(tempfile.mkdtemp())
(work / "Read.java").write_text(READER, encoding="utf-8")
(work / "in.tsv").write_text("".join("\t".join([str(n.get("k", 1)), ".".join(map(str, n.get("mv") or [1, 9, 0])), *("".join("," + hexed(t) for t in n.get(x) or []) for x in ("d1", "d2")), hexed(n.get("xs") or "")]) + "\n" for _, _, n in rows), encoding="utf-8")
jars = ":".join(map(str, Path(sys.argv[1]).glob("*.jar")))
r = subprocess.run(["java", "-Xmx700m", "-cp", jars, str(work / "Read.java"), str(work / "in.tsv"), str(work / "out.txt")], capture_output=True, text=True)
if r.returncode:
    print(r.stderr[:3000])
    raise SystemExit(1)
theirs = (work / "out.txt").read_text(encoding="utf-8").split("\n")
total, shown = Counter(), 0
# the library gives a letter as a number, we give its name: letters are compared as "a letter"
for (name, now, notes), line in zip(rows, theirs):
    want, got = line.split("\x01"), ours(notes)
    want[0] = " ".join(w for w in want[0].split(" ") if w not in ("FINAL", "OPEN", "ABSTRACT", "SEALED", "PUBLIC", "PRIVATE", "INTERNAL", "PROTECTED", "LOCAL", "PRIVATE_TO_THIS", "CLASS", "INTERFACE", "ENUM_CLASS", "ENUM_ENTRY", "ANNOTATION_CLASS", "OBJECT", "COMPANION_OBJECT"))
    letters = set()
    try:
        r_ = kotlin_meta._bytes(notes.get("d1") or [])
        size, at = kotlin_meta._number(r_, 0)
        names = kotlin_meta._Names(r_[at:at + size], notes.get("d2") or [])

        def dig(raw, depth=0):
            for n, v in kotlin_meta._fields(raw):
                if isinstance(v, bytes) and depth < 4 and n in (3, 4, 5, 9, 10):
                    if n in (4, 5):
                        try:
                            letters.add(names(dict(kotlin_meta._fields(v)).get(2, 0)))
                        except kotlin_meta.DAMAGE:
                            pass
                    try:
                        dig(v, depth + 1)
                    except kotlin_meta.DAMAGE:
                        pass
        dig(r_[at + size:])
    except (*kotlin_meta.DAMAGE,):
        pass
    plain = lambda t: re.sub(r"(?<![\w.])T\d+(?![\w(:])", "#", t.replace("class .", "class "))  # noqa: E731
    mine = lambda t: re.sub(r"(?<![\w.])(" + "|".join(map(re.escape, sorted(letters or {"\x02"}, key=len, reverse=True))) + r"|type parameter \d+)(?![\w(:])", "#", t)  # noqa: E731
    total["notes"] += 1
    total["lines"] += len(want)
    if [plain(x) for x in want] == [mine(x) for x in got]:
        total["the same"] += 1
    else:
        total["different"] += 1
        if shown < 12:
            shown += 1
            bad = next(((a, b) for a, b in zip([*map(plain, want), *["(end)"] * 9], [*map(mine, got), "(end)"]) if a != b), None)
            print(name, now, notes.get("k"), notes.get("mv"), str(bad)[:300])
print(dict(total))
