import csv
import os
from collections import Counter


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
PRIORITY = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "semantic_review_priority.csv")
CLAIMS = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "claim_candidates.csv")
PILOT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "top20_pilot_review.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "processed_semantic_review_queue.csv")


def unknown(value):
    return not value or value.lower().strip() in ("unknown", "n/a", "none", "not published")


def main():
    with open(MAIN, newline="", encoding="utf-8-sig") as f:
        main_rows = {r["cve_id"]: r for r in csv.DictReader(f)}

    pilot = {}
    with open(PILOT, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            pilot[r["cve_id"]] = r

    claims = {}
    with open(CLAIMS, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            claims.setdefault(r["cve_id"], []).append(r)

    fields = [
        "cve_id", "priority", "processing_status", "review_decision",
        "review_basis", "confidence", "tier", "claim_candidate_rows",
        "canonical_change_recommended",
    ]
    processed = []
    with open(PRIORITY, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            cid = r["cve_id"]
            row = main_rows[cid]
            cv_claims = claims.get(cid, [])
            claim_text = " ".join(
                " ".join((
                    c.get("affected_fixed_candidates", ""),
                    c.get("impact_root_cause_candidates", ""),
                    c.get("mitigation_candidates", ""),
                ))
                for c in cv_claims
            ).lower()

            if cid in pilot:
                decision = pilot[cid]["review_decision"]
                basis = pilot[cid]["review_basis"]
                canonical = pilot[cid]["canonical_change_recommended"]
                status = "pilot_reviewed"
            elif not cv_claims:
                decision = "source_unavailable"
                basis = "No claim candidates mapped to this CVE."
                canonical = "no"
                status = "triaged"
            elif any(x in claim_text for x in (
                "no known fixed", "no fixed version", "no patch", "patched versions none",
            )) and not unknown(row.get("fixed_versions", "")):
                decision = "conflict_manual_review"
                basis = "Candidate text indicates no fix while the dataset has a fixed version/range."
                canonical = "manual_review"
                status = "triaged"
            elif any(x in claim_text for x in (
                "fixed in ", "fixed version", "patched in ", "patched versions",
            )) and unknown(row.get("fixed_versions", "")):
                decision = "conflict_manual_review"
                basis = "Candidate text may provide a fix while the dataset fix is unknown/not published."
                canonical = "manual_review"
                status = "triaged"
            elif any(cv_claims):
                decision = "source_mapped_pending_semantic_review"
                basis = "Mapped claim candidates exist; direct source semantics are not yet human-verified."
                canonical = "no"
                status = "triaged"
            else:
                decision = "source_unavailable"
                basis = "No usable mapped claim candidates."
                canonical = "no"
                status = "triaged"

            processed.append({
                "cve_id": cid,
                "priority": r["priority"],
                "processing_status": status,
                "review_decision": decision,
                "review_basis": basis,
                "confidence": row.get("research_confidence", ""),
                "tier": row.get("reachability_tier", ""),
                "claim_candidate_rows": len(cv_claims),
                "canonical_change_recommended": canonical,
            })

    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(processed)

    print("processed", len(processed), "unique", len({r["cve_id"] for r in processed}))
    print(Counter(r["review_decision"] for r in processed))


if __name__ == "__main__":
    main()
