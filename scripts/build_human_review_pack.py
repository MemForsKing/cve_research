import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
PRIORITY = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "semantic_review_priority.csv")
CLAIMS = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "claim_candidates.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "human_review_pack.csv")
LIMIT = 500


def main():
    with open(MAIN, newline="", encoding="utf-8-sig") as f:
        main_rows = {r["cve_id"]: r for r in csv.DictReader(f)}
    claims = {}
    with open(CLAIMS, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            claims.setdefault(r["cve_id"], []).append(r)

    with open(PRIORITY, newline="", encoding="utf-8-sig") as f:
        priority_rows = list(csv.DictReader(f))

    fields = [
        "priority", "cve_id", "confidence", "tier", "title", "technical_description",
        "root_cause", "affected_versions", "fixed_versions", "vendor_advisory_url",
        "fix_commit_url", "claim_urls", "affected_fixed_candidates",
        "impact_root_cause_candidates", "mitigation_candidates", "review_decision",
    ]
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        count = 0
        for p in priority_rows:
            cid = p["cve_id"]
            row = main_rows[cid]
            cv_claims = claims.get(cid, [])
            writer.writerow({
                "priority": p["priority"],
                "cve_id": cid,
                "confidence": row.get("research_confidence", ""),
                "tier": row.get("reachability_tier", ""),
                "title": row.get("title", ""),
                "technical_description": row.get("technical_description", "")[:1200],
                "root_cause": row.get("root_cause", "")[:1200],
                "affected_versions": row.get("affected_versions", ""),
                "fixed_versions": row.get("fixed_versions", ""),
                "vendor_advisory_url": row.get("vendor_advisory_url", ""),
                "fix_commit_url": row.get("fix_commit_url", ""),
                "claim_urls": " ; ".join(dict.fromkeys(r.get("url", "") for r in cv_claims))[:2000],
                "affected_fixed_candidates": " || ".join(r.get("affected_fixed_candidates", "") for r in cv_claims)[:3000],
                "impact_root_cause_candidates": " || ".join(r.get("impact_root_cause_candidates", "") for r in cv_claims)[:3000],
                "mitigation_candidates": " || ".join(r.get("mitigation_candidates", "") for r in cv_claims)[:3000],
                "review_decision": "",
            })
            count += 1
            if count >= LIMIT:
                break
    print("wrote", min(LIMIT, len(priority_rows)), "human review rows")


if __name__ == "__main__":
    main()
