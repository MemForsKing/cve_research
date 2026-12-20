import csv
import json
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "data", "per_cve_review", "evidence_ledger.csv")
CACHE = os.path.join(ROOT, "data", "per_cve_review", "fetch_cache", "fetch_results.jsonl")


def main():
    results = {}
    if os.path.exists(CACHE):
        with open(CACHE, encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    results.setdefault(r["cve_id"], []).append(r)
                except (json.JSONDecodeError, KeyError):
                    pass

    with open(LEDGER, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for row in rows:
        records = results.get(row["cve_id"], [])
        if not records:
            continue
        statuses = [r.get("status", "") for r in records]
        successes = [r for r in records if r.get("status") == "200"]
        row["source_attempt_count"] = len(records)
        row["http_status_summary"] = ",".join(sorted(set(statuses)))
        if successes:
            row["successful_sources"] = ";".join(r["url"] for r in successes[:20])
            row["source_mapped"] = "cve_mention_pending"
            row["review_status"] = "source_text_available"
        elif any(s in ("403", "429", "503") for s in statuses):
            row["review_status"] = "blocked_by_access"
        elif statuses:
            row["review_status"] = "fetch_attempted"

    with open(LEDGER, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print("ledger reconciled", sum(bool(results.get(r["cve_id"])) for r in rows), "CVEs")


if __name__ == "__main__":
    main()
