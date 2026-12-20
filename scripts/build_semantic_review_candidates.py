import csv
import gzip
import html
import json
import os
import re


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUMMARY = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "source_relevance_summary.csv")
DETAIL = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "source_relevance_detail.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "claim_candidates.csv")


def clean_text(text):
    text = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", " ", text, flags=re.I | re.S)
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    text = re.sub(r"\s+", " ", text)
    return text


def snippets(text, cid, limit=3):
    text = clean_text(text)
    lower = text.lower()
    cid_lower = cid.lower()
    positions = [m.start() for m in re.finditer(re.escape(cid_lower), lower)]
    if not positions:
        return []
    output = []
    for pos in positions[:limit]:
        start = max(0, text.rfind(".", 0, pos) + 1)
        end = text.find(".", pos)
        if end < 0:
            end = min(len(text), pos + 700)
        snippet = text[start:end + 1].strip()
        if 20 <= len(snippet) <= 1200:
            output.append(snippet)
    unique = []
    for snippet in output:
        if snippet not in unique:
            unique.append(snippet)
    return unique[:limit]


def class_snippets(snippets):
    claim = {
        "affected_fixed": [],
        "impact_root_cause": [],
        "mitigation": [],
    }
    patterns = {
        "affected_fixed": re.compile(r"\b(affected|fixed|patched|versions?|upgrade)\b", re.I),
        "impact_root_cause": re.compile(r"\b(impact|root cause|allows|can cause|vulnerable|unauthenticated|execute)\b", re.I),
        "mitigation": re.compile(r"\b(mitigat|workaround|upgrade|patch|update|fixed version)\b", re.I),
    }
    for snippet in snippets:
        for category, pattern in patterns.items():
            if pattern.search(snippet):
                claim[category].append(snippet)
    return claim


def main():
    substantive = set()
    with open(SUMMARY, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            if int(r.get("substantive_sources", "0")) > 0:
                substantive.add(r["cve_id"])

    details = {}
    with open(DETAIL, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            if r["cve_id"] not in substantive or r.get("substantive", "").lower() != "true":
                continue
            if r["cve_id"] not in details:
                details[r["cve_id"]] = []
            details[r["cve_id"]].append(r)

    fields = [
        "cve_id", "url", "source_sha256", "affected_fixed_candidates",
        "impact_root_cause_candidates", "mitigation_candidates", "review_status",
    ]
    count = 0
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for cid in sorted(substantive):
            candidates = []
            for source in details.get(cid, [])[:8]:
                path = source.get("text_path", "")
                if not path or not os.path.exists(path):
                    continue
                try:
                    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as g:
                        text = g.read(250000)
                except (OSError, EOFError):
                    continue
                snippets_found = snippets(text, cid)
                claims = class_snippets(snippets_found)
                if any(claims.values()):
                    candidates.append((source, claims))

            for source, claims in candidates[:3]:
                writer.writerow({
                    "cve_id": cid,
                    "url": source.get("url", ""),
                    "source_sha256": source.get("source_sha256", ""),
                    "affected_fixed_candidates": " || ".join(claims["affected_fixed"])[:3000],
                    "impact_root_cause_candidates": " || ".join(claims["impact_root_cause"])[:3000],
                    "mitigation_candidates": " || ".join(claims["mitigation"])[:3000],
                    "review_status": "unreviewed_candidate",
                })
                count += 1
    print("wrote", count, "claim candidate rows")


if __name__ == "__main__":
    main()
