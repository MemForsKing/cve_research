import csv
import json
import os
import re
import sys
import glob
import json
from collections import Counter
from urllib.parse import urlparse


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")


def fail(lines, message):
    lines.append(message)


def main():
    errors = []
    warnings = []
    with open(CSV_PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        fields = reader.fieldnames or []

    required = (
        "cve_id", "reachability_tier", "technical_description", "root_cause",
        "reachable_conditions", "not_reachable_conditions", "inconclusive_conditions",
        "mitigations_workarounds", "research_confidence", "source_type",
        "source_urls", "retrieval_date", "field_confidence",
    )
    for field in required:
        if field not in fields:
            fail(errors, f"missing CSV field: {field}")

    if len(rows) != 14546:
        fail(errors, f"expected 14546 rows, found {len(rows)}")

    ids = [r["cve_id"] for r in rows]
    if len(ids) != len(set(ids)):
        fail(errors, f"duplicate CVE rows: {len(ids) - len(set(ids))}")
    invalid = [cid for cid in ids if not re.match(r"^CVE-\d{4}-\d{4,}$", cid)]
    if invalid:
        fail(errors, f"invalid CVE IDs: {invalid[:5]}")

    for field in (
        "technical_description", "root_cause", "reachable_conditions",
        "not_reachable_conditions", "inconclusive_conditions",
        "mitigations_workarounds",
    ):
        empty = sum(not r.get(field, "").strip() for r in rows)
        if empty:
            fail(errors, f"{field}: {empty} empty rows")

    for field, maximum in (
        ("technical_description", 1200),
        ("root_cause", 1200),
        ("reachable_conditions", 700),
        ("not_reachable_conditions", 700),
        ("inconclusive_conditions", 700),
        ("mitigations_workarounds", 600),
    ):
        over = sum(len(r.get(field, "")) > maximum for r in rows)
        if over:
            warnings.append(f"{field}: {over} rows exceed {maximum} characters")

    generic = {
        "not_reachable_conditions": "Patched/unaffected version or component not deployed",
        "inconclusive_conditions": "Source-level symbols, exact request/dataflow",
    }
    for field, phrase in generic.items():
        count = sum(
            r.get("reachability_tier") == "Local Advisory-Synthesized"
            and phrase.lower() in r.get(field, "").lower()
            for r in rows
        )
        if count:
            warnings.append(f"{field}: {count} Local Advisory-Synthesized rows retain generic phrase")

    for r in rows:
        confidence = r.get("research_confidence", "")
        if confidence not in ("Low", "Medium", "High"):
            fail(errors, f"{r['cve_id']}: invalid confidence {confidence}")
        if r.get("field_confidence", "") and r["field_confidence"] not in ("Low", "Medium", "High"):
            fail(errors, f"{r['cve_id']}: invalid field confidence {r['field_confidence']}")
        for field in ("vendor_advisory_url", "fix_commit_url", "other_references"):
            value = r.get(field, "")
            if re.search(r"https://(?:[\"']|$)", value):
                fail(errors, f"{r['cve_id']}: URL placeholder in {field}")
            for url in re.findall(r"https://[^\s;,]+", value):
                url = url.rstrip(".,)]}>\"'")
                if url in ("https:", "https", "https://"):
                    continue
                parsed = urlparse(url)
                if parsed.scheme != "https" or not parsed.netloc or "." not in parsed.netloc:
                    fail(errors, f"{r['cve_id']}: malformed {field} URL")

    json_ids = set()
    for p in glob.glob(os.path.join(ROOT, "data", "deep_enriched", "*.json")):
        try:
            with open(p, encoding="utf-8") as f:
                batch = json.load(f)
            json_ids.update(r.get("cve_id", "") for r in batch.get("records", []))
        except (OSError, json.JSONDecodeError):
            continue
    if len(json_ids) < 14000:
        warnings.append(f"deep_enriched JSON coverage unexpectedly low: {len(json_ids)} IDs")

    for field in (
        "reachable_conditions", "not_reachable_conditions", "inconclusive_conditions",
        "mitigations_workarounds",
    ):
        counts = Counter(r[field] for r in rows)
        duplicate_groups = sum(count > 1 for count in counts.values())
        largest = max(counts.values()) if counts else 0
        print(f"{field}: duplicate groups={duplicate_groups}, largest={largest}")

    print(f"rows={len(rows)} errors={len(errors)} warnings={len(warnings)}")
    for item in errors:
        print("ERROR", item)
    for item in warnings:
        print("WARNING", item)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
