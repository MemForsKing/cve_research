import glob
import html
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENRICHED = os.path.join(ROOT, "data", "deep_enriched")
GHSA_CACHE = "/tmp/github_advisory_cache.jsonl"
SPECIAL_CACHE = "/tmp/special_advisory_cache.jsonl"


def clean(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def ghsa_to_cves():
    mapping = {}
    for pat in ("stage1_*.json", "stage2_*.json", "stage3_*.json"):
        for p in glob.glob(os.path.join(ROOT, "data", "enrich_queue", pat)):
            try:
                batch = json.load(open(p, encoding="utf-8"))
            except Exception:
                continue
            for item in batch.get("items", []):
                for ghsa in re.findall(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", item.get("aliases", ""), re.I):
                    mapping.setdefault(ghsa.upper(), set()).add(item["cve_id"])
    return mapping


def load_jsonl(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rows.append(json.loads(line))
            except Exception:
                pass
    return rows


def ghsa_title(record):
    title = clean(record.get("title", ""))
    title = re.sub(r"\s*·\s*CVE-\d{4}-\d+.*$", "", title, flags=re.I)
    title = re.sub(r"\s*·\s*GitHub Advisory Database(?:\s*·\s*GitHub)?\s*$", "", title, flags=re.I)
    return title[:300]


def extract_section(text, names):
    for name in names:
        match = re.search(rf"(?is)\b{name}\b(.{{0,2500}}?)(?:\b(?:Details|Patches?|Workarounds?|References|Credits|Suggested Fix|Mitigations?|Severity|CVE ID)\b|$)", text)
        if match:
            value = clean(match.group(1).lstrip(" :-"))
            if len(value) > 40:
                return value[:2500]
    return ""


def advisory_summary(text):
    summary = re.search(r"(?is)\bSummary\b(.{0,1800}?)(?:\bDetails\b|$)", text)
    if summary:
        value = clean(summary.group(1).lstrip(" :-"))
        if value:
            return value[:1800]
    return clean(text)[:1800]


def merge_ghsa(records_by_cve, ghsa_map):
    applied = 0
    ghsa_rows = load_jsonl(GHSA_CACHE)
    for row in ghsa_rows:
        ghsa = row.get("ghsa", "").upper()
        for cid in ghsa_map.get(ghsa, set()):
            rec = records_by_cve.get(cid)
            if rec is None:
                continue
            description = clean(row.get("description"))
            if not description:
                continue
            rec["vendor_advisory_url"] = "https://github.com/advisories/" + ghsa
            if ghsa_title(row):
                rec["title"] = ghsa_title(row)
            rec["technical_description"] = description[:12000]
            root_cause = extract_section(description, ("Root Cause", "Cause"))
            rec["root_cause"] = clean(root_cause or advisory_summary(description))[:3000]
            mitigation = extract_section(description, ("Patches?", "Workarounds?", "Suggested Fix", "Mitigations?"))
            if mitigation:
                rec["mitigations_workarounds"] = mitigation[:2500]
            rec["research_confidence"] = "High" if len(description) >= 1800 else "Medium"
            note = clean(rec.get("research_notes"))
            rec["research_notes"] = clean(note + " Live GitHub Advisory page fetched and text mapped to this CVE (GHSA " + ghsa + ").")
            applied += 1
    return applied


def specialist_urls_to_cves():
    special = {clean(r.get("url")) for r in load_jsonl(SPECIAL_CACHE) if r.get("url")}
    if not special:
        return {}
    mapping = {}
    idx = json.load(open(os.path.join(ROOT, "data", "cve_to_osv_index.json"), encoding="utf-8"))
    for cid, relatives in idx.items():
        for rel in relatives[:4]:
            path = rel if os.path.isabs(rel) else os.path.join(ROOT, rel)
            try:
                osv = json.load(open(path, encoding="utf-8"))
            except Exception:
                continue
            for ref in osv.get("references", []):
                url = clean(ref.get("url"))
                if url in special:
                    mapping.setdefault(url, set()).add(cid)
    return mapping


def merge_special(records_by_cve):
    applied = 0
    url_map = specialist_urls_to_cves()
    for row in load_jsonl(SPECIAL_CACHE):
        url = clean(row.get("url"))
        text = clean(row.get("text"))
        if not url or not text:
            continue
        for cid in url_map.get(url, set()) & set(records_by_cve):
            rec = records_by_cve[cid]
            note = clean(rec.get("research_notes"))
            if url not in note:
                rec["research_notes"] = clean(note + " Additional primary/specialist source fetched: " + url)
            if not clean(rec.get("vendor_advisory_url")) or rec.get("vendor_advisory_url") == "Unknown":
                rec["vendor_advisory_url"] = url
            if len(text) >= 2500 and rec.get("research_confidence") != "High":
                rec["research_confidence"] = "Medium"
            applied += 1
    return applied


def load_reconstructed_records():
    mapping = {}
    paths = []
    for n in range(188, 223):
        p = os.path.join(ENRICHED, f"stage1_{n:04d}.json")
        if os.path.isfile(p):
            paths.append(p)
    paths += glob.glob(os.path.join(ENRICHED, "stage2_*.json"))
    paths += glob.glob(os.path.join(ENRICHED, "stage3_*.json"))
    for p in paths:
        try:
            batch = json.load(open(p, encoding="utf-8"))
            for rec in batch.get("records", []):
                mapping[rec["cve_id"]] = rec
        except Exception:
            pass
    return mapping


def main():
    records_by_cve = load_reconstructed_records()
    ghsa_map = ghsa_to_cves()
    ghsa_applied = merge_ghsa(records_by_cve, ghsa_map)
    special_applied = merge_special(records_by_cve)
    print("records", len(records_by_cve), "GHSA mappings applied", ghsa_applied, "specialist mappings applied", special_applied)

    for p in sorted(glob.glob(os.path.join(ENRICHED, "stage1_*.json")) + glob.glob(os.path.join(ENRICHED, "stage2_*.json")) + glob.glob(os.path.join(ENRICHED, "stage3_*.json"))):
        try:
            batch = json.load(open(p, encoding="utf-8"))
        except Exception:
            continue
        changed = False
        for rec in batch.get("records", []):
            cid = rec["cve_id"]
            if cid in records_by_cve:
                if rec is not records_by_cve[cid]:
                    rec.update(records_by_cve[cid])
                changed = True
        if changed:
            with open(p, "w", encoding="utf-8") as f:
                json.dump(batch, f, indent=2)
                f.write("\n")


if __name__ == "__main__":
    main()
