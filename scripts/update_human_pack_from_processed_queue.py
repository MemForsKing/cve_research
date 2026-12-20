import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "human_review_pack.csv")
PROCESSED = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "processed_semantic_review_queue.csv")


def main():
    with open(PROCESSED, newline="", encoding="utf-8-sig") as f:
        processed = {r["cve_id"]: r for r in csv.DictReader(f)}

    with open(PACK, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for field in ("processed_review_decision", "processed_review_basis", "processed_status"):
        if field not in fields:
            fields.append(field)

    for row in rows:
        decision = processed.get(row["cve_id"], {})
        if decision:
            row["processed_review_decision"] = decision["review_decision"]
            row["processed_review_basis"] = decision["review_basis"]
            row["processed_status"] = decision["processing_status"]

    with open(PACK, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print("updated", len(rows), "human pack rows")


if __name__ == "__main__":
    main()
