import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
RELEVANCE = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "source_relevance_summary.csv")
CLAIMS = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "claim_candidates.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "field_evidence_ledger.csv")


def main():
    with open(MAIN, newline="", encoding="utf-8-sig") as f:
        main_rows = {r["cve_id"]: r for r in csv.DictReader(f)}
    with open(RELEVANCE, newline="", encoding="utf-8-sig") as f:
        relevance = {r["cve_id"]: r for r in csv.DictReader(f)}

    claims = {}
    with open(CLAIMS, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            claims.setdefault(r["cve_id"], []).append(r)

    fields = [
        "cve_id", "research_confidence", "reachability_tier", "substantive_sources",
        "claim_candidate_rows", "title_evidence", "cwe_evidence", "affected_fixed_evidence",
        "impact_root_cause_evidence", "mitigation_evidence", "manual_review_status",
    ]
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for cid in sorted(main_rows):
            row = main_rows[cid]
            rel = relevance.get(cid, {})
            cv_claims = claims.get(cid, [])
            affected = " ; ".join(r.get("affected_fixed_candidates", "") for r in cv_claims if r.get("affected_fixed_candidates"))[:1200]
            impact = " ; ".join(r.get("impact_root_cause_candidates", "") for r in cv_claims if r.get("impact_root_cause_candidates"))[:1200]
            mitigation = " ; ".join(r.get("mitigation_candidates", "") for r in cv_claims if r.get("mitigation_candidates"))[:1200]
            writer.writerow({
                "cve_id": cid,
                "research_confidence": row.get("research_confidence", ""),
                "reachability_tier": row.get("reachability_tier", ""),
                "substantive_sources": rel.get("substantive_sources", "0"),
                "claim_candidate_rows": len(cv_claims),
                "title_evidence": "candidate snippets require semantic review" if cv_claims else "no mapped claim candidates",
                "cwe_evidence": "source/CWE cross-check required",
                "affected_fixed_evidence": affected or "no candidate",
                "impact_root_cause_evidence": impact or "no candidate",
                "mitigation_evidence": mitigation or "no candidate",
                "manual_review_status": "pending",
            })
    print("wrote", OUT)


if __name__ == "__main__":
    main()
