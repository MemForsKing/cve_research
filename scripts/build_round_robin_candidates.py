import csv
import os
from collections import defaultdict


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INPUT = os.path.join(ROOT, "data", "per_cve_review", "source_candidates.csv")
OUTPUT = os.path.join(ROOT, "data", "per_cve_review", "source_candidates_roundrobin.csv")


def main():
    grouped = defaultdict(list)
    with open(INPUT, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            grouped[row["cve_id"]].append(row)

    fields = ["cve_id", "source_url", "source_kind", "discovery"]
    max_round = max((len(v) for v in grouped.values()), default=0)
    written = 0
    with open(OUTPUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for index in range(max_round):
            for cid in sorted(grouped):
                if index < len(grouped[cid]):
                    writer.writerow(grouped[cid][index])
                    written += 1
    print("wrote", written, "round-robin candidates")


if __name__ == "__main__":
    main()
