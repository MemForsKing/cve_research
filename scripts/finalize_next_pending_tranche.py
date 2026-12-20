import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "unattended_next_batch.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "next_pending_tranche_results.csv")


DECISIONS = {
    "CVE-2026-7301": ("source_review_pending", "Specialist report needs independent corroboration before claim acceptance."),
    "CVE-2026-7374": ("accepted_with_limits", "Red Hat errata candidates require direct CVE-page/package association; errata URL is secondary for field detail."),
    "CVE-2022-3023": ("source_review_pending", "Third-party advisory requires stronger primary or vendor corroboration."),
    "CVE-2024-23687": ("source_review_pending", "VulnCheck mirror requires primary FOLIO/vendor/source corroboration."),
    "CVE-2024-27319": ("accepted_with_limits", "Fedora package-announcement plus ONNX advisory context supports package/fix review; exact upstream range requires source/diff check."),
    "CVE-2025-30404": ("source_review_pending", "Meta advisory may require access/login; no canonical change until direct text is verified."),
    "CVE-2025-30405": ("source_review_pending", "Meta advisory may require access/login; no canonical change until direct text is verified."),
    "CVE-2025-54950": ("source_review_pending", "Meta advisory may require access/login; GitHub/candidate corroboration should be reviewed."),
    "CVE-2025-54952": ("source_review_pending", "Meta advisory may require access/login; commit/range association requires corroboration."),
    "CVE-2023-22069": ("accepted_with_limits", "Oracle October 2023 CPU is primary but page-level text alone does not establish all CVE-specific internal details."),
    "CVE-2023-22072": ("accepted_with_limits", "Oracle October 2023 CPU is primary but page-level text alone does not establish all CVE-specific internal details."),
    "CVE-2023-22089": ("accepted_with_limits", "Oracle October 2023 CPU is primary but page-level text alone does not establish all CVE-specific internal details."),
    "CVE-2024-24294": ("accepted_with_limits", "Secondary gist/claim candidates require source/diff corroboration; retain uncertainty."),
    "CVE-2024-36573": ("accepted_with_limits", "Secondary gist/claim candidates require source/diff corroboration; retain uncertainty."),
}


def main():
    with open(SOURCE, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for row in rows:
        cid = row["cve_id"]
        if cid in DECISIONS:
            decision, basis = DECISIONS[cid]
            row["next_decision"] = decision
            row["next_basis"] = basis
            row["canonical_change_recommended"] = "no"

    if "next_decision" not in fields:
        fields += ["next_decision", "next_basis", "canonical_change_recommended"]

    selected = [r for r in rows if r["cve_id"] in DECISIONS]
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(selected)

    import collections
    print(collections.Counter(r["next_decision"] for r in selected))


if __name__ == "__main__":
    main()
