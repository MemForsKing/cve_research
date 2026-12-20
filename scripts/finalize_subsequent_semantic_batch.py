import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "subsequent_semantic_batch.csv")


DECISIONS = {
    "CVE-2025-0377": ("accepted_with_limits", "GitHub Advisory/HashiCorp CVE mapping directly supports go-slug zip-slip <0.16.3 and fixed 0.16.3."),
    "CVE-2025-65720": ("accepted_with_limits", "GitHub Advisory directly supports GPT Researcher MCP STDIO RCE claim and affected 0.14.5-0.14.7 with no patched version."),
}


def main():
    with open(PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for row in rows:
        cid = row["cve_id"]
        if cid in DECISIONS:
            decision, basis = DECISIONS[cid]
            row["stage_decision"] = decision
            row["stage_basis"] = basis
            row["canonical_change_recommended"] = "no"
        elif not row.get("stage_decision"):
            row["stage_decision"] = "source_review_pending"
            row["stage_basis"] = ""
            row["canonical_change_recommended"] = "no"

    with open(PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    import collections
    print(collections.Counter(r["stage_decision"] for r in rows))


if __name__ == "__main__":
    main()
