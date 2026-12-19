import csv
import glob
import json
import os
import re
from urllib.parse import urlparse


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
OSV_INDEX = os.path.join(ROOT, "data", "cve_to_osv_index.json")
OUT_DIR = os.path.join(ROOT, "data", "per_cve_review")
LEDGER = os.path.join(OUT_DIR, "evidence_ledger.csv")
CANDIDATES = os.path.join(OUT_DIR, "source_candidates.csv")


def urls(value):
    found = []
    for url in re.findall(r"https://[^\s;,]+", value or ""):
        url = url.rstrip(".,)]}>\"'")
        parsed = urlparse(url)
        if parsed.scheme == "https" and parsed.netloc:
            if url not in found:
                found.append(url)
    return found


def local_osv_candidates(cid, osv_index):
    found = []
    for relative in osv_index.get(cid, [])[:8]:
        path = relative if os.path.isabs(relative) else os.path.join(ROOT, relative)
        try:
            with open(path, encoding="utf-8") as f:
                osv = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        for ref in osv.get("references", []):
            url = ref.get("url", "")
            if url.startswith("http") and url not in found:
                found.append(url)
    return found


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(CSV_PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    with open(OSV_INDEX, encoding="utf-8") as f:
        osv_index = json.load(f)

    ledger_fields = [
        "cve_id", "review_status", "source_candidate_count", "source_attempt_count",
        "successful_sources", "source_mapped", "http_status_summary", "confidence_before",
        "confidence_after", "tier_before", "tier_after", "manual_review_reason",
        "field_change_count", "reviewer",
    ]
    with open(LEDGER, "w", newline="", encoding="utf-8") as ledger_file:
        writer = csv.DictWriter(ledger_file, fieldnames=ledger_fields)
        writer.writeheader()

        cand_file = open(CANDIDATES, "w", newline="", encoding="utf-8")
        cand_fields = ["cve_id", "source_url", "source_kind", "discovery"]
        cand_writer = csv.DictWriter(cand_file, fieldnames=cand_fields)
        cand_writer.writeheader()

        for row in rows:
            candidates = []
            for url in urls(row.get("vendor_advisory_url", "")):
                candidates.append((url, "vendor/advisory", "csv.vendor_advisory_url"))
            for url in urls(row.get("fix_commit_url", "")):
                candidates.append((url, "fix/commit", "csv.fix_commit_url"))
            for url in urls(row.get("other_references", "")):
                candidates.append((url, "reference", "csv.other_references"))
            for url in local_osv_candidates(row["cve_id"], osv_index):
                candidates.append((url, "OSV reference", "local.osv"))

            deduped = []
            seen = set()
            for url, kind, discovery in candidates:
                key = url
                if key not in seen:
                    seen.add(key)
                    deduped.append((url, kind, discovery))
                    cand_writer.writerow({
                        "cve_id": row["cve_id"],
                        "source_url": url,
                        "source_kind": kind,
                        "discovery": discovery,
                    })

            status = "not_started"
            if not deduped:
                status = "no_candidate"
            writer.writerow({
                "cve_id": row["cve_id"],
                "review_status": status,
                "source_candidate_count": len(deduped),
                "source_attempt_count": 0,
                "successful_sources": "",
                "source_mapped": "",
                "http_status_summary": "",
                "confidence_before": row.get("research_confidence", ""),
                "confidence_after": row.get("research_confidence", ""),
                "tier_before": row.get("reachability_tier", ""),
                "tier_after": row.get("reachability_tier", ""),
                "manual_review_reason": "",
                "field_change_count": 0,
                "reviewer": "",
            })
        cand_file.close()

    print("ledger", LEDGER)
    print("candidates", CANDIDATES)
    print("rows", len(rows))


if __name__ == "__main__":
    main()
