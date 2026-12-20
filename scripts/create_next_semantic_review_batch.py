import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "human_review_pack.csv")
PROCESSED = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "processed_semantic_review_queue.csv")
OUT_DIR = os.path.join(ROOT, "data", "per_cve_review", "semantic_review")
CONFLICTS = os.path.join(OUT_DIR, "conflict_manual_review.csv")
NEXT_BATCH = os.path.join(OUT_DIR, "next_pending_review_batch.csv")


def main(batch_size=20):
    with open(PACK, newline="", encoding="utf-8-sig") as f:
        pack_reader = csv.DictReader(f)
        pack_fields = pack_reader.fieldnames
        pack_rows = list(pack_reader)

    with open(PROCESSED, newline="", encoding="utf-8-sig") as f:
        processed = list(csv.DictReader(f))

    conflicts = [r for r in processed if r["review_decision"] == "conflict_manual_review"]
    if conflicts:
        fields = list(processed[0].keys())
        with open(CONFLICTS, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(conflicts)

    pending = [
        r for r in pack_rows
        if r.get("processed_review_decision") == "source_mapped_pending_semantic_review"
    ]
    batch = pending[:batch_size]
    if batch:
        fields = list(pack_fields)
        for field in ("batch_decision", "batch_basis", "batch_url", "batch_reviewer"):
            if field not in fields:
                fields.append(field)
        with open(NEXT_BATCH, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(batch)

    print("conflicts", len(conflicts))
    print("pending in pack", len(pending))
    print("next batch", len(batch))


if __name__ == "__main__":
    main()
