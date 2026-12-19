import csv
import os
from collections import Counter


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
OUTPUT = os.path.join(ROOT, "data", "quality_reports", "duplicate_field_hotspots.csv")

FIELDS = (
    "vulnerable_functions_methods",
    "vulnerable_files_classes_artifacts",
    "static_detection_patterns",
    "reachable_conditions",
    "not_reachable_conditions",
    "inconclusive_conditions",
    "mitigations_workarounds",
)


def main():
    with open(CSV_PATH, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))

    report = []
    for field in FIELDS:
        counts = Counter(r[field] for r in rows)
        top_value, top_count = counts.most_common(1)[0]
        report.append({
            "field": field,
            "duplicate_groups": sum(count > 1 for count in counts.values()),
            "largest_group_rows": top_count,
            "largest_group_preview": top_value[:500],
        })

    os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)
    with open(OUTPUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["field", "duplicate_groups", "largest_group_rows", "largest_group_preview"])
        writer.writeheader()
        writer.writerows(report)

    for r in report:
        print(r["field"], r["duplicate_groups"], r["largest_group_rows"])


if __name__ == "__main__":
    main()
