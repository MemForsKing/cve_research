import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "human_review_pack.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "subsequent_semantic_batch.csv")
PRIOR = [
    "top20_pilot_review.csv",
    "next_pending_review_results.csv",
    "following_pending_review_batch.csv",
    "unattended_next_batch.csv",
    "next_pending_tranche_results.csv",
]


def main(batch_size=20):
    sem_dir = os.path.dirname(OUT)
    reviewed = set()
    for name in PRIOR:
        path = os.path.join(sem_dir, name)
        if not os.path.exists(path):
            continue
        with open(path, newline="", encoding="utf-8-sig") as f:
            reviewed.update(r["cve_id"] for r in csv.DictReader(f))

    with open(PACK, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    batch = [r for r in rows if r["cve_id"] not in reviewed][:batch_size]
    for field in ("stage_decision", "stage_basis", "canonical_change_recommended"):
        if field not in fields:
            fields.append(field)

    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(batch)
    print("batch", len(batch), "remaining", sum(r["cve_id"] not in reviewed for r in rows) - len(batch))


if __name__ == "__main__":
    main()
