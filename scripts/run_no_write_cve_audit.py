import csv
import glob
import json
import os
import re
from collections import Counter
from urllib.parse import urlparse


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
LEDGER = os.path.join(ROOT, "data", "per_cve_review", "evidence_ledger.csv")


def malformed_url(value):
    if re.search(r"https://(?:[\"']|$)", value or ""):
        return True
    for url in re.findall(r"https://[^\s;,]+", value or ""):
        url = url.rstrip(".,)]}>\"'")
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc or "." not in parsed.netloc:
            return True
    return False


def main():
    with open(CSV_PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    errors = []
    warnings = []
    ids = [r["cve_id"] for r in rows]
    if len(rows) != 14546:
        errors.append(f"row count {len(rows)}")
    if len(ids) != len(set(ids)):
        errors.append(f"duplicate CVE rows {len(ids)-len(set(ids))}")
    if [x for x in ids if not re.match(r"^CVE-\d{4}-\d{4,}$", x)]:
        errors.append("invalid CVE identifier(s)")

    for r in rows:
        for field in ("vendor_advisory_url", "fix_commit_url", "other_references"):
            if malformed_url(r.get(field, "")):
                errors.append(f"{r['cve_id']} malformed {field}")
        if r.get("research_confidence") not in ("Low", "Medium", "High"):
            errors.append(f"{r['cve_id']} invalid confidence")

    json_ids = set()
    json_bad = []
    for p in glob.glob(os.path.join(ROOT, "data", "deep_enriched", "*.json")):
        try:
            with open(p, encoding="utf-8") as f:
                batch = json.load(f)
            json_ids.update(r.get("cve_id", "") for r in batch.get("records", []))
        except (OSError, json.JSONDecodeError) as e:
            json_bad.append((p, str(e)))

    ledger_count = 0
    if os.path.exists(LEDGER):
        with open(LEDGER, newline="", encoding="utf-8-sig") as f:
            ledger_count = sum(1 for _ in csv.DictReader(f))

    print("rows", len(rows))
    print("ledger rows", ledger_count)
    print("JSON IDs", len(json_ids))
    print("JSON bad", len(json_bad))
    print("errors", len(errors))
    print("warnings", len(warnings))
    for e in errors[:30]:
        print("ERROR", e)
    for w in warnings[:30]:
        print("WARNING", w)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
