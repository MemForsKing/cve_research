"""Assemble and validate Tier 2 deep-dive reachability CSV from data/deep/batch_*.json."""
import collections
import csv
from defang import strip_and_collect_rows, write_links_csv
import glob
import gzip
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEEP_DIR = os.path.join(ROOT, "data", "deep")
RAW = os.path.join(ROOT, "data", "raw")
OUT_CSV = os.path.join(ROOT, "cves_2022_2026_deep_reachability.csv")

FIELDNAMES = [
    "cve_id",
    "aliases",
    "title",
    "language",
    "software_category",
    "ecosystem",
    "vendor_maintainer",
    "component",
    "package_identifiers",
    "affected_versions",
    "fixed_versions",
    "published_date",
    "cvss_v3_score",
    "cvss_v3_vector",
    "cvss_v4",
    "cwe",
    "cisa_kev",
    "epss_score",
    "epss_percentile",
    "public_exploit",
    "vulnerability_class",
    "technical_description",
    "root_cause",
    "vulnerable_functions_methods",
    "entry_points_attack_surface",
    "vulnerable_files_classes_artifacts",
    "presence_indicators",
    "required_configuration",
    "default_config_vulnerable",
    "runtime_environment_preconditions",
    "attacker_input_requirements",
    "reachable_conditions",
    "not_reachable_conditions",
    "inconclusive_conditions",
    "static_detection_patterns",
    "runtime_verification",
    "mitigations_workarounds",
    "vex_justification",
    "vendor_advisory_url",
    "fix_commit_url",
    "other_references",
    "research_confidence",
    "research_notes",
]

def load_kev():
    kev = {}
    p = os.path.join(RAW, "kev.json")
    if os.path.exists(p):
        for v in json.load(open(p)).get("vulnerabilities", []):
            kev[v["cveID"]] = v.get("dateAdded", "")
    return kev

def load_epss():
    epss = {}
    p = os.path.join(RAW, "epss.csv.gz")
    if os.path.exists(p):
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("#") or line.startswith("cve,"):
                    continue
                parts = line.strip().split(",")
                if len(parts) >= 3:
                    epss[parts[0]] = (parts[1], parts[2])
    return epss

def clean(val):
    if val is None:
        return ""
    s = re.sub(r"[\r\n\t]+", " ", str(val)).strip()
    s = re.sub(r"  +", " ", s)
    return s

def main():
    kev = load_kev()
    epss = load_epss()
    files = sorted(glob.glob(os.path.join(DEEP_DIR, "batch_*.json")))
    print(f"Found {len(files)} batch files in {DEEP_DIR}")

    by_cve = {}
    for fp in files:
        try:
            j = json.load(open(fp))
        except Exception as e:
            print(f"ERROR reading {fp}: {e}")
            continue
        for rec in j.get("records", []):
            cid = clean(rec.get("cve_id", "")).upper()
            if not re.match(r"^CVE-\d{4}-\d{4,}$", cid):
                print(f"Skipping invalid cve_id '{cid}' in {os.path.basename(fp)}")
                continue
            # Keep richer record if duplicate
            score_len = sum(len(str(v)) for v in rec.values())
            if cid not in by_cve or score_len > by_cve[cid][0]:
                by_cve[cid] = (score_len, rec)

    rows = []
    lang_counts = collections.Counter()
    year_counts = collections.Counter()
    cat_counts = collections.Counter()
    conf_counts = collections.Counter()
    kev_count = 0

    for cid, (_, rec) in by_cve.items():
        row = {k: clean(rec.get(k, "")) for k in FIELDNAMES}
        row["cve_id"] = cid
        # Authoritative KEV & EPSS enrichment
        if cid in kev:
            row["cisa_kev"] = f"Yes (added {kev[cid]})"
            kev_count += 1
        elif not row["cisa_kev"]:
            row["cisa_kev"] = "No"
        ep_s, ep_p = epss.get(cid, ("", ""))
        row["epss_score"] = ep_s
        row["epss_percentile"] = ep_p

        rows.append(row)
        lang_counts[row["language"]] += 1
        pub = row["published_date"]
        year_counts[pub[:4] if len(pub) >= 4 else "Unknown"] += 1
        cat_counts[row["software_category"]] += 1
        conf_counts[row["research_confidence"]] += 1

    # Sort by language, then published_date desc, then cve_id
    rows.sort(key=lambda r: (r["language"], r["published_date"], r["cve_id"]), reverse=True)

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDNAMES)
        w.writeheader()
        links = []
        w.writerows(strip_and_collect_rows(rows, links, source_name=os.path.basename(OUT_CSV)))
    links_csv = OUT_CSV[:-4] + "_links.csv"
    write_links_csv(links_csv, links)

    print(f"\nWrote {len(rows)} unique verified CVEs to {OUT_CSV}")
    print("By language:", dict(lang_counts))
    print("By published year:", dict(sorted(year_counts.items())))
    print("By software_category:", dict(cat_counts))
    print("By confidence:", dict(conf_counts))
    print(f"CISA KEV matches: {kev_count}")

    # Check completeness of critical reachability columns
    critical_cols = [
        "vulnerable_functions_methods",
        "presence_indicators",
        "reachable_conditions",
        "not_reachable_conditions",
        "inconclusive_conditions",
        "vendor_advisory_url",
    ]
    for col in critical_cols:
        empty = sum(1 for r in rows if not r[col] or r[col].lower() in ("n/a", "none"))
        print(f"  Missing/empty '{col}': {empty}/{len(rows)}")

if __name__ == "__main__":
    main()
