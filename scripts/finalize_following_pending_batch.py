import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "following_pending_review_batch.csv")


RESULTS = {
    "CVE-2023-1537": "GitHub Advisory directly supports Answer capture-replay authentication bypass before 1.0.6, fixed 1.0.6.",
    "CVE-2024-45595": "GitHub Advisory directly supports D-Tale RCE through publicly hosted Custom Filter/Chart Builder before 3.14.1, fixed 3.14.1.",
    "CVE-2025-1793": "GitHub Advisory directly supports llama_index <0.12.28 SQL injection in vector-store integrations, fixed 0.12.28.",
    "CVE-2025-22146": "GitHub Advisory directly supports Sentry SAML SSO impersonation on affected 21.12.0-<25.1.0, fixed 25.1.0.",
    "CVE-2025-28384": "GitHub Advisory directly supports OpenC3 COSMOS 6.0.0 script-api directory traversal; source references fixed 6.1.0/release.",
    "CVE-2025-57735": "Apache oss-security directly supports Airflow 3.0.0-<3.2.0 logout JWT reuse and fix 3.2.0.",
    "CVE-2025-68398": "GitHub Advisory directly supports Weblate <5.15.1 Git config overwrite/RCE impact and fixed 5.15.1.",
    "CVE-2026-107726": "GitHub Advisory directly supports affected Hazelcast ranges and fixed 5.7.0/enterprise-specific 5.5.10/5.4.5 variants; exact edition matrix should remain limited.",
    "CVE-2026-1114": "GitHub Advisory directly supports LoLLMs <2.2.0 weak JWT secret/privilege escalation and fixed 2.2.0.",
    "CVE-2026-20750": "Gitea 1.25.4 release directly associates CVE-2026-20750 with fixed org-project permission-check issue.",
}


def main():
    with open(PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for row in rows:
        cid = row["cve_id"]
        if cid in RESULTS:
            row["stage_decision"] = "accepted_with_limits"
            row["stage_basis"] = RESULTS[cid]
            row["canonical_change_recommended"] = "no; field-level source review required"
        else:
            row["stage_decision"] = "source_review_pending"
            row["stage_basis"] = ""
            row["canonical_change_recommended"] = "no"

    with open(PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print("accepted", sum(r["stage_decision"] == "accepted_with_limits" for r in rows), "pending", sum(r["stage_decision"] == "source_review_pending" for r in rows))


if __name__ == "__main__":
    main()
