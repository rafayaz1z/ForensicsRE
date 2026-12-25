"""LAB ONLY (reva-final-01): why functions of the standard library are not rebuilt, counted; 4 files at a time.
    python3 lab/python_reasons.py NAMES IN.pkl ...      (IN.pkl: made by lab/oracle_pysource.py compile; NAMES: how many examples for each reason)"""
import collections
import multiprocessing
import pickle
import sys
import time

sys.path.insert(0, ".")


def one(job):
    from forensicsre.engines.binary import pymarshal, pysource
    name, version, data = job
    t = time.time()
    try:
        _, n, failed = pysource.rebuild(pymarshal.load(data, version), version, 60)
    except Exception as exc:
        return name, version, 0, [("(file)", repr(exc))], time.time() - t
    return name, version, n, [(c.name, w) for c, w in failed], time.time() - t


if __name__ == "__main__":
    jobs = []
    for f in sys.argv[2:]:
        version, rows = pickle.load(open(f, "rb"))
        jobs += [(name, version, data) for name, data in rows]
    total, why, seen = collections.Counter(), collections.Counter(), {}
    with multiprocessing.Pool(4) as pool:
        for name, version, n, failed, _ in pool.imap_unordered(one, jobs, 8):
            total[version] += n
            for f, w in failed:
                why[version, w] += 1
                seen.setdefault((version, w), []).append(f"{name.split('/')[-1]}:{f}")
    for v in sorted(total):
        rows = [(k, w) for (v2, w), k in why.items() if v2 == v]
        print("%d.%d" % v, total[v], "functions, not rebuilt", sum(k for k, _ in rows))
        for k, w in sorted(rows, reverse=True):
            print("   ", k, w, seen[v, w][:int(sys.argv[1])])
