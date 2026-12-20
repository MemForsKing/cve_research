import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "field_evidence_ledger.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "manual_exception_queue.csv")


def reason(row):
    reasons = []
    if row["research_confidence"] == "Low":
        reasons.append("low confidence")
    if row["substantive_sources"] == "0":
        reasons.append("no substantive source mapping")
    if row["claim_candidate_rows"] == "0":
        reasons.append("no claim candidates")
    return " ; ".join(reasons)


def main():
    with open(LEDGER, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))

    fields = [
        "cve_id", "research_confidence", "reachability_tier", "substantive_sources",
        "claim_candidate_rows", "exception_reasons",
    ]
    exceptions = []
    for row in rows:
        reasons = reason(row)
        if reasons:
            exceptions.append({
                "cve_id": row["cve_id"],
                "research_confidence": row["research_confidence"],
                "reachability_tier": row["reachability_tier"],
                "substantive_sources": row["substantive_sources"],
                "claim_candidate_rows": row["claim_candidate_rows"],
                "exception_reasons": reasons,
            })

    exceptions.sort(key=lambda r: (
        r["research_confidence"] != "Low",
        int(r["substantive_sources"] or 0),
        r["cve_id"],
    ))
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(exceptions)
    print("wrote", len(exceptions), "exceptions")


if __name__ == "__main__":
    main()
