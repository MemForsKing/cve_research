import csv
import glob
import os
import re


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
SEMANTIC_DIR = os.path.join(ROOT, "data", "per_cve_review", "semantic_review")
BACKUP = CSV_PATH + ".pre_semantic_review"

DECISION_FIELDS = (
    "primary_review_decision",
    "stage_decision",
    "next_decision",
    "unattended_decision",
)
BASIS_FIELDS = (
    "primary_review_basis",
    "stage_basis",
    "next_basis",
    "unattended_basis",
)


def urls(value):
    found = []
    for url in re.findall(r"https://[^\s;,]+", value or ""):
        url = url.rstrip(".,)]}>\"'")
        if url not in found:
            found.append(url)
    return found


def collect_reviews():
    reviews = {}
    paths = [
        os.path.join(SEMANTIC_DIR, "next_pending_review_results.csv"),
        os.path.join(SEMANTIC_DIR, "following_pending_review_batch.csv"),
        os.path.join(SEMANTIC_DIR, "next_pending_tranche_results.csv"),
        os.path.join(SEMANTIC_DIR, "unattended_next_batch.csv"),
        os.path.join(SEMANTIC_DIR, "subsequent_semantic_batch.csv"),
    ]
    for path in paths:
        if not os.path.exists(path):
            continue
        with open(path, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                decision = next((row.get(field, "") for field in DECISION_FIELDS if row.get(field, "")), "")
                if decision != "accepted_with_limits":
                    continue
                basis = next((row.get(field, "") for field in BASIS_FIELDS if row.get(field, "")), "")
                source_urls = []
                for field in ("claim_urls", "vendor_advisory_url", "source_urls"):
                    source_urls += urls(row.get(field, ""))
                reviews[row["cve_id"]] = {
                    "basis": basis,
                    "source_urls": source_urls,
                }
    return reviews


def main():
    reviews = collect_reviews()
    if not os.path.exists(BACKUP):
        import shutil
        shutil.copy2(CSV_PATH, BACKUP)

    with open(CSV_PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    if "source_type" not in fields:
        fields.append("source_type")
    if "source_urls" not in fields:
        fields.append("source_urls")

    changed = 0
    for row in rows:
        review = reviews.get(row["cve_id"])
        if not review:
            continue
        current_urls = urls(row.get("source_urls", ""))
        if not current_urls:
            current_urls = urls(row.get("vendor_advisory_url", ""))
        for url in review["source_urls"]:
            if url not in current_urls:
                current_urls.append(url)
        row["source_urls"] = " ; ".join(current_urls)[:1200]
        row["source_type"] = "Reviewed primary/specialist source (limits recorded)"
        marker = "[semantic review: accepted_with_limits]"
        notes = row.get("research_notes", "")
        if marker not in notes:
            row["research_notes"] = (notes + " " + marker).strip()
        changed += 1

    with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print("accepted_with_limits unique", len(reviews))
    print("CSV rows updated", changed)
    print("backup", BACKUP)


if __name__ == "__main__":
    main()
