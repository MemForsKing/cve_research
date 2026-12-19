import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")


def main():
    with open(PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    changed = []
    for row in rows:
        if row["cve_id"] == "CVE-2023-45285" and row.get("vendor_advisory_url", "").strip() in ('https://', 'https://"'):
            row["vendor_advisory_url"] = ""
            changed.append(row["cve_id"])
        for field in ("vendor_advisory_url", "fix_commit_url", "other_references"):
            value = row.get(field, "")
            cleaned = value.strip()
            if cleaned.endswith('"') and "://" in cleaned:
                cleaned = cleaned[:-1].rstrip()
                row[field] = cleaned
                changed.append(f"{row['cve_id']}:{field}")

    with open(PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print("Fixed known URL artifacts:", ", ".join(changed) or "none")


if __name__ == "__main__":
    main()
