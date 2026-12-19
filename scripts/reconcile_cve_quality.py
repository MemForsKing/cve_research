import csv
import glob
import json
import os
import re


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
DEEP_CSV = os.path.join(ROOT, "cves_2022_2026_deep_reachability.csv")
ENRICHED_DIR = os.path.join(ROOT, "data", "deep_enriched")
REPORT_DIR = os.path.join(ROOT, "data", "quality_reports")


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)


def load_json_ids():
    ids = set()
    for p in glob.glob(os.path.join(ENRICHED_DIR, "*.json")):
        try:
            with open(p, encoding="utf-8") as f:
                batch = json.load(f)
            ids.update(r.get("cve_id", "") for r in batch.get("records", []))
        except (OSError, json.JSONDecodeError):
            pass
    return ids


def write_csv(path, fields, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main():
    os.makedirs(REPORT_DIR, exist_ok=True)
    _, rows = read_csv(CSV_PATH)
    _, deep_rows = read_csv(DEEP_CSV)
    deep_csv_ids = {r["cve_id"] for r in deep_rows}
    json_ids = load_json_ids()
    csv_ids = {r["cve_id"] for r in rows}

    canonical_missing = sorted(deep_csv_ids - json_ids)
    write_csv(
        os.path.join(REPORT_DIR, "curated_csv_missing_from_deep_json.csv"),
        ["cve_id", "reason"],
        [{"cve_id": cid, "reason": "Present in curated deep CSV but absent from deep_enriched JSON"} for cid in canonical_missing],
    )

    tier_conflicts = []
    for r in rows:
        tier = r.get("reachability_tier", "")
        confidence = r.get("research_confidence", "")
        source = r.get("source_type", "")
        if tier == "Deep Vendor-Verified" and confidence in ("Low", "Medium"):
            tier_conflicts.append({**r, "conflict": f"{tier}/{confidence}"})
        if tier == "Local Advisory-Synthesized" and confidence == "High" and "GitHub Advisory" not in source:
            tier_conflicts.append({**r, "conflict": f"{tier}/High without GHSA source"})

    conflict_fields = list(rows[0].keys()) + ["conflict"] if rows else ["cve_id", "conflict"]
    write_csv(
        os.path.join(REPORT_DIR, "tier_confidence_conflicts.csv"),
        conflict_fields,
        tier_conflicts,
    )

    malformed = []
    for r in rows:
        for field in ("vendor_advisory_url", "fix_commit_url", "other_references"):
            value = r.get(field, "")
            if re.search(r"https://(?:[\"']|$)", value) or re.search(r"https://[\"']", value):
                malformed.append({"cve_id": r["cve_id"], "field": field, "value": value})
    write_csv(
        os.path.join(REPORT_DIR, "malformed_url_placeholders.csv"),
        ["cve_id", "field", "value"],
        malformed,
    )

    print("curated CSV IDs:", len(deep_csv_ids))
    print("JSON IDs:", len(json_ids))
    print("curated CSV missing from JSON:", len(canonical_missing))
    print("tier/confidence conflicts:", len(tier_conflicts))
    print("malformed URL placeholders:", len(malformed))


if __name__ == "__main__":
    main()
