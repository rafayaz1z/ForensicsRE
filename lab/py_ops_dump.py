"""LAB ONLY (rx-12): prints the instruction table of the Python that runs it, as one JSON line. The product file forensicsre/data/python_ops.json is made from these lines."""
import dis
import importlib.util
import json
import opcode
import sys

v = sys.version_info[:2]
names = {n: c for n, c in opcode.opmap.items() if c < 256 and not n.startswith("INSTRUMENTED_")}
cache = getattr(opcode, "_inline_cache_entries", None)
if cache is None:
    cache = {}
elif isinstance(cache, dict):
    cache = {n: c for n, c in cache.items() if c and n in names}
else:
    cache = {n: cache[c] for n, c in names.items() if c < len(cache) and cache[c]}
out = {"version": "%d.%d" % v, "magic": int.from_bytes(importlib.util.MAGIC_NUMBER[:2], "little"), "ops": names, "cache": cache,
       "have_argument": opcode.HAVE_ARGUMENT, "hasarg": sorted(getattr(dis, "hasarg", [])) and [c for c in sorted(dis.hasarg) if c < 256], "jrel": [c for c in dis.hasjrel if c < 256], "jabs": [c for c in dis.hasjabs if c < 256],
       "binary": [x[1] for x in getattr(opcode, "_nb_ops", [])]}
for n in ("_intrinsic_1_descs", "_intrinsic_2_descs", "_special_method_names"):
    out[n] = list(getattr(opcode, n, []))
out["common"] = [getattr(x, "__name__", str(x)) for x in getattr(opcode, "_common_constants", [])]
print(json.dumps(out))
