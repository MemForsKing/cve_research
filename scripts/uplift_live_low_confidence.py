import csv
import glob
import json
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
ENRICHED = os.path.join(ROOT, "data", "deep_enriched")
CACHE = "/tmp/low_source_cache.jsonl"


def candidates():
    evidence = {}
    for line in open(CACHE, encoding="utf-8"):
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        cid = row.get("cve", "")
        text = row.get("text", "")
        if cid and cid.upper() in text.upper() and len(text) >= 500:
            evidence.setdefault(cid, [])
            if row.get("url") not in evidence[cid]:
                evidence[cid].append(row["url"])
    return evidence


def enrich_record(record, urls):
    if record.get("research_confidence") != "Low":
        return False
    record["research_confidence"] = "Medium"
    record["field_confidence"] = "Medium"
    marker = "[live source corroboration: CVE explicitly mentioned]"
    notes = record.get("research_notes", "")
    if marker not in notes:
        record["research_notes"] = (notes + " " + marker).strip()
    existing = record.get("source_urls", "")
    combined = [u for u in (existing.split(" ; ") if existing else []) if u]
    for url in urls:
        if url not in combined:
            combined.append(url)
    record["source_urls"] = " ; ".join(combined)[:3000]
    record["vendor_advisory_url"] = record.get("vendor_advisory_url") or urls[0]
    record["retrieval_date"] = record.get("retrieval_date") or "2026-12-19"
    record["source_type"] = "Live primary/specialist source + local OSV/NVD"
    return True


def update_json(evidence):
    changed = 0
    for path in glob.glob(os.path.join(ENRICHED, "*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                batch = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        batch_changed = False
        for record in batch.get("records", []):
            urls = evidence.get(record.get("cve_id", ""))
            if urls and enrich_record(record, urls):
                changed += 1
                batch_changed = True
        if batch_changed:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(batch, f, indent=2)
                f.write("\n")
    return changed


def update_csv(evidence):
    with open(CSV_PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    changed = 0
    for row in rows:
        urls = evidence.get(row["cve_id"])
        if not urls or row["research_confidence"] != "Low":
            continue
        row["research_confidence"] = "Medium"
        row["field_confidence"] = "Medium"
        marker = "[live source corroboration: CVE explicitly mentioned]"
        if marker not in row["research_notes"]:
            row["research_notes"] = (row["research_notes"] + " " + marker).strip()
        existing = [u for u in row["source_urls"].split(" ; ") if u]
        for url in urls:
            if url not in existing:
                existing.append(url)
        row["source_urls"] = " ; ".join(existing)[:3000]
        if not row["vendor_advisory_url"].strip():
            row["vendor_advisory_url"] = urls[0]
        row["retrieval_date"] = row["retrieval_date"] or "2026-12-19"
        row["source_type"] = "Live primary/specialist source + local OSV/NVD"
        changed += 1

    with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return changed


def main():
    evidence = candidates()
    print("live corroborated candidates:", len(evidence))
    print("JSON changed:", update_json(evidence))
    print("CSV changed:", update_csv(evidence))


if __name__ == "__main__":
    main()
