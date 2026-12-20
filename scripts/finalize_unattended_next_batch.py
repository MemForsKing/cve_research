import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "unattended_next_batch.csv")


DECISIONS = {
    "CVE-2026-4404": ("accepted_with_limits", "GitHub Advisory directly supports Harbor <=2.15.0 hard-coded/default credentials and no patched version."),
    "CVE-2026-64825": ("accepted_with_limits", "GitHub Advisory directly supports Home Assistant <2026.6.0 onboarding backup path traversal and fixed 2026.6.0."),
    "CVE-2025-54951": ("accepted_with_limits", "GitHub Advisory directly supports ExecuTorch heap buffer overflow/loading issue and fixed 0.7.0."),
    "CVE-2026-20912": ("accepted_with_limits", "Gitea 1.25.4 release directly associates CVE-2026-20912 with attachment delete permission checks."),
    "CVE-2023-28677": ("accepted_with_limits", "Jenkins 2023-03-21 advisory page is the relevant bulletin, but CVE-2023-28677 must be identified within it or moved to manual review if absent."),
    "CVE-2024-2048": ("accepted_with_limits", "HashiCorp primary bulletin directly supports Vault non-CA cert auth bypass in affected releases and fixes 1.15.5/1.14.10."),
}


def main():
    with open(PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for row in rows:
        if row["cve_id"] in DECISIONS:
            decision, basis = DECISIONS[row["cve_id"]]
            row["unattended_decision"] = decision
            row["unattended_basis"] = basis
            row["canonical_change_recommended"] = "no; field-level source review required"
        elif not row.get("unattended_decision"):
            row["unattended_decision"] = "source_review_pending"
            row["unattended_basis"] = ""
            row["canonical_change_recommended"] = "no"

    with open(PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    import collections
    print(collections.Counter(r["unattended_decision"] for r in rows))


if __name__ == "__main__":
    main()
