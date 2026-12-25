"""LAB ONLY (reva-more-09, G9): time of counting the bytes of one file. FORENSICSRE_COUNT_WORKERS=1 for one process. py -3.14 lab/time_count.py FILE"""
import os, sys, time
sys.path.insert(0, ".")
from forensicsre.engines.binary import entropy


def main():
    data = open(sys.argv[1], "rb").read()
    t = time.perf_counter(); c = entropy.ByteCounts(data); counts = c.counts(0, len(data)); dt = time.perf_counter() - t
    print(f"workers={os.environ.get('FORENSICSRE_COUNT_WORKERS', 'default')} how={c.how} seconds={dt:.1f} entropy={entropy.counts_entropy(counts)} sum={sum(counts.values())}")


if __name__ == "__main__":
    main()
