import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INPUT = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
OUTPUT = os.path.join(ROOT, "data", "quality_review_low_confidence.csv")


def score(row):
    value = 0
    if not row.get("vendor_advisory_url", "").strip():
        value += 4
    if not row.get("fix_commit_url", "").strip() or row["fix_commit_url"].lower() == "unknown":
        value += 2
    if "Live GitHub Advisory page" not in row.get("research_notes", ""):
        value += 3
    if "Additional primary/specialist source" not in row.get("research_notes", ""):
        value += 1
    return value


def main():
    os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)
    with open(INPUT, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    low = [r for r in rows if r.get("research_confidence", "").lower() == "low"]
    low.sort(key=lambda r: (-score(r), r["cve_id"]))
    fields = [
        "cve_id", "reachability_tier", "title", "vendor_advisory_url", "fix_commit_url",
        "research_confidence", "source_type", "source_urls", "research_notes",
    ]
    with open(OUTPUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["review_priority"] + fields)
        writer.writeheader()
        for row in low:
            writer.writerow({"review_priority": score(row), **{k: row.get(k, "") for k in fields}})
    print(f"Wrote {len(low)} Low-confidence CVEs to {OUTPUT}")


if __name__ == "__main__":
    main()
