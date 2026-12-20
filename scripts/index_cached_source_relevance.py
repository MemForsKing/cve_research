import csv
import gzip
import json
import os
import re
from collections import defaultdict


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")
CACHE = os.path.join(ROOT, "data", "per_cve_review", "fetch_cache", "fetch_results.jsonl")
OUT_DIR = os.path.join(ROOT, "data", "per_cve_review", "semantic_review")
SUMMARY = os.path.join(OUT_DIR, "source_relevance_summary.csv")
DETAIL = os.path.join(OUT_DIR, "source_relevance_detail.csv")


def package_terms(row):
    value = (row.get("package_identifiers", "") or "") + " " + (row.get("component", "") or "")
    terms = set()
    for term in re.findall(r"[A-Za-z0-9_.@/-]{4,}", value):
        term = term.lower().strip(".,;")
        if term and term not in ("cpe", "pypi", "maven", "npm", "golang"):
            terms.add(term)
    return sorted(terms)[:8]


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(MAIN, newline="", encoding="utf-8-sig") as f:
        rows = {r["cve_id"]: r for r in csv.DictReader(f)}

    aggregate = defaultdict(lambda: {
        "candidate_sources": 0, "cve_mentions": 0, "package_mentions": 0,
        "substantive": 0, "mapped_urls": set(),
    })
    detail_fields = [
        "cve_id", "url", "status", "text_chars", "source_sha256",
        "cve_explicitly_mentioned", "package_explicitly_mentioned",
        "substantive", "text_path",
    ]

    with open(DETAIL, "w", newline="", encoding="utf-8") as detail_file:
        writer = csv.DictWriter(detail_file, fieldnames=detail_fields)
        writer.writeheader()

        with open(CACHE, encoding="utf-8") as f:
            for line in f:
                try:
                    source = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if source.get("status") != "200":
                    continue
                cid = source.get("cve_id", "")
                path = source.get("text_path", "")
                if not cid or not path or not os.path.exists(path):
                    continue
                try:
                    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as g:
                        text = g.read(250000).lower()
                except (OSError, EOFError):
                    continue

                aggregate[cid]["candidate_sources"] += 1
                cve_mentioned = cid.lower() in text
                terms = package_terms(rows.get(cid, {}))
                package_mentioned = any(term in text for term in terms)
                substantive = len(text) >= 500 and (cve_mentioned or package_mentioned)
                if cve_mentioned:
                    aggregate[cid]["cve_mentions"] += 1
                if package_mentioned:
                    aggregate[cid]["package_mentions"] += 1
                if substantive:
                    aggregate[cid]["substantive"] += 1
                    aggregate[cid]["mapped_urls"].add(source.get("url", ""))

                writer.writerow({
                    "cve_id": cid,
                    "url": source.get("url", ""),
                    "status": source.get("status", ""),
                    "text_chars": source.get("text_chars", ""),
                    "source_sha256": source.get("text_sha256", ""),
                    "cve_explicitly_mentioned": cve_mentioned,
                    "package_explicitly_mentioned": package_mentioned,
                    "substantive": substantive,
                    "text_path": path,
                })

    summary_fields = [
        "cve_id", "candidate_sources", "cve_mentions", "package_mentions",
        "substantive_sources", "mapped_url_count", "semantic_review_status",
    ]
    with open(SUMMARY, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=summary_fields)
        writer.writeheader()
        for cid in sorted(rows):
            agg = aggregate[cid]
            status = "substantive_mapped" if agg["substantive"] else (
                "cve_or_package_mentioned" if agg["cve_mentions"] or agg["package_mentions"] else "no_mapped_200"
            )
            writer.writerow({
                "cve_id": cid,
                "candidate_sources": agg["candidate_sources"],
                "cve_mentions": agg["cve_mentions"],
                "package_mentions": agg["package_mentions"],
                "substantive_sources": agg["substantive"],
                "mapped_url_count": len(agg["mapped_urls"]),
                "semantic_review_status": status,
            })

    print("wrote", SUMMARY)
    print("wrote", DETAIL)


if __name__ == "__main__":
    main()
