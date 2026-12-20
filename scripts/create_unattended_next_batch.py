import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "human_review_pack.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "unattended_next_batch.csv")
PRIOR = [
    os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "top20_pilot_review.csv"),
    os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "next_pending_review_results.csv"),
    os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "following_pending_review_batch.csv"),
]


def main():
    reviewed = set()
    for path in PRIOR:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reviewed.update(r["cve_id"] for r in csv.DictReader(f))

    with open(os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "following_pending_review_batch.csv"), newline="", encoding="utf-8-sig") as f:
        prior_batch = list(csv.DictReader(f))
    prior_pending = [r["cve_id"] for r in prior_batch if r.get("stage_decision") == "source_review_pending"]

    with open(PACK, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)
    by_cve = {r["cve_id"]: r for r in rows}

    subsequent = [r for r in rows if r["cve_id"] not in reviewed]
    selected_ids = prior_pending + [r["cve_id"] for r in subsequent[:10]]
    selected = [by_cve[cid] for cid in selected_ids]

    for field in ("unattended_decision", "unattended_basis", "canonical_change_recommended"):
        if field not in fields:
            fields.append(field)

    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(selected)
    print("wrote", len(selected), "rows")


if __name__ == "__main__":
    main()
