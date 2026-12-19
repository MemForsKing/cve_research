import csv
import glob
import json
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
DEEP_CSV = os.path.join(ROOT, "cves_2022_2026_deep_reachability.csv")
ENRICHED = os.path.join(ROOT, "data", "deep_enriched")


def usable(value):
    return bool(str(value or "").strip()) and str(value).strip().lower() not in ("unknown", "n/a", "none")


def uplift_level(row):
    tier = row.get("reachability_tier", "")
    confidence = row.get("research_confidence", "")
    if confidence != "Low":
        return ""

    if tier == "Deep Vendor-Verified":
        notes = row.get("research_notes", "").lower()
        if "[web-verified]" in notes or "web verified" in notes or "primary-source" in notes:
            return "Medium"
        return ""

    if tier == "Deep Advisory-Synthesized":
        if usable(row.get("vendor_advisory_url")) and (
            usable(row.get("fix_commit_url"))
            or len(row.get("technical_description", "")) >= 300
            or len(row.get("other_references", "")) >= 20
        ):
            return "Medium"
        return ""

    if tier == "Local Advisory-Synthesized":
        if usable(row.get("vendor_advisory_url")) and (
            usable(row.get("fix_commit_url"))
            or len(row.get("technical_description", "")) >= 500
        ):
            return "Medium"
    return ""


def update_json(upgraded):
    changed = 0
    for path in glob.glob(os.path.join(ENRICHED, "*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                batch = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        batch_changed = False
        for record in batch.get("records", []):
            cid = record.get("cve_id", "")
            level = upgraded.get(cid)
            if level:
                record["research_confidence"] = level
                record["field_confidence"] = level
                notes = record.get("research_notes", "")
                marker = "[confidence uplift: evidence corroborated]"
                if marker not in notes:
                    record["research_notes"] = (notes + " " + marker).strip()
                batch_changed = True
                changed += 1
        if batch_changed:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(batch, f, indent=2)
                f.write("\n")
    return changed


def update_csv(path, upgraded):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    changed = 0
    for row in rows:
        level = upgraded.get(row["cve_id"])
        if level:
            row["research_confidence"] = level
            if "field_confidence" in row:
                row["field_confidence"] = level
            if "research_notes" in row:
                marker = "[confidence uplift: evidence corroborated]"
                if marker not in row["research_notes"]:
                    row["research_notes"] = (row["research_notes"] + " " + marker).strip()
            changed += 1

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return changed


def main():
    with open(CSV_PATH, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))

    upgraded = {r["cve_id"]: uplift_level(r) for r in rows if uplift_level(r)}
    print("uplift candidates:", len(upgraded))
    print("JSON records changed:", update_json(upgraded))
    print("main CSV records changed:", update_csv(CSV_PATH, upgraded))
    print("deep CSV records changed:", update_csv(DEEP_CSV, upgraded))


if __name__ == "__main__":
    main()
