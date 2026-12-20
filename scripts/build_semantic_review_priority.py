import csv
import os
from collections import Counter


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
SUMMARY = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "source_relevance_summary.csv")
CANDIDATES = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "claim_candidates.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "semantic_review_priority.csv")


def priority(row, source_count, claim_count):
    score = 0
    if row.get("research_confidence") == "Low":
        score += 50
    elif row.get("research_confidence") == "Medium":
        score += 10
    if row.get("reachability_tier") == "Deep Vendor-Verified":
        score += 20
    if int(source_count or 0) >= 3:
        score += 5
    if int(claim_count or 0):
        score += 5
    if not row.get("fix_commit_url", "").strip() or row.get("fix_commit_url", "").lower() in ("unknown", "n/a"):
        score += 2
    return score


def main():
    with open(MAIN, newline="", encoding="utf-8-sig") as f:
        main_rows = {r["cve_id"]: r for r in csv.DictReader(f)}
    with open(SUMMARY, newline="", encoding="utf-8-sig") as f:
        sources = {r["cve_id"]: r for r in csv.DictReader(f)}
    claim_counts = Counter()
    with open(CANDIDATES, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            claim_counts[r["cve_id"]] += 1

    fields = [
        "priority", "cve_id", "research_confidence", "reachability_tier",
        "substantive_sources", "claim_candidate_rows", "source_type", "reason",
    ]
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        entries = []
        for cid in sorted(claim_counts):
            row = main_rows[cid]
            source = sources.get(cid, {})
            source_count = int(source.get("substantive_sources", "0") or 0)
            claim_count = claim_counts[cid]
            score = priority(row, source_count, claim_count)
            reason = "claim candidates available"
            if row.get("research_confidence") == "Low":
                reason = "Low confidence + claim candidates"
            elif row.get("reachability_tier") == "Deep Vendor-Verified":
                reason = "Vendor tier + candidate corroboration review"
            entries.append({
                "priority": score,
                "cve_id": cid,
                "research_confidence": row.get("research_confidence", ""),
                "reachability_tier": row.get("reachability_tier", ""),
                "substantive_sources": source_count,
                "claim_candidate_rows": claim_count,
                "source_type": row.get("source_type", ""),
                "reason": reason,
            })
        entries.sort(key=lambda r: (-int(r["priority"]), r["cve_id"]))
        writer.writerows(entries)
    print("wrote", len(entries), "priority CVEs")


if __name__ == "__main__":
    main()
