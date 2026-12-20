import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "human_review_pack.csv")
PILOT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "top20_pilot_review.csv")
NEXT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "next_pending_review_results.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "following_pending_review_batch.csv")
MANIFEST = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "review_batch_manifest.csv")


def main(batch_size=20):
    reviewed = set()
    for path in (PILOT, NEXT):
        with open(path, newline="", encoding="utf-8-sig") as f:
            reviewed.update(r["cve_id"] for r in csv.DictReader(f))

    with open(PACK, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    pending = [r for r in rows if r["cve_id"] not in reviewed]
    batch = pending[:batch_size]
    for field in ("stage_decision", "stage_basis", "stage_url", "stage_reviewer"):
        if field not in fields:
            fields.append(field)

    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(batch)

    manifest_fields = ["stage", "batch_file", "rows", "reviewed_before", "pending_after"]
    manifest_row = {
        "stage": "following_pending_01",
        "batch_file": OUT,
        "rows": len(batch),
        "reviewed_before": len(reviewed),
        "pending_after": len(pending) - len(batch),
    }
    with open(MANIFEST, "a", newline="", encoding="utf-8") as f:
        if os.path.getsize(MANIFEST) == 0:
            csv.DictWriter(f, fieldnames=manifest_fields).writeheader()
        f.seek(0, 2)
        writer = csv.DictWriter(f, fieldnames=manifest_fields)
        writer.writerow(manifest_row)

    print("batch", len(batch), "pending remaining", len(pending) - len(batch))


if __name__ == "__main__":
    main()
