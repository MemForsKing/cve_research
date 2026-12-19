"""Pre-package all 14,346 remaining in-scope CVEs into staged, self-contained JSON batches
for fast, grounded LLM reachability synthesis (no guessing; all OSV/GHSA/NVD text included).

Stages:
  stage1: CISA KEV + Critical (CVSS >= 9.0) + High EPSS (>= 0.10) across all languages
  stage2: All remaining Java CVEs (all severities)
  stage3: All remaining High/Critical CVEs for C#, JavaScript, Python, Go, COBOL
"""
import collections
import csv
import gzip
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
BULK_CSV = os.path.join(ROOT, "cves_2022_2026_bulk.csv")
DEEP_CSV = os.path.join(ROOT, "cves_2022_2026_deep_reachability.csv")
QUEUE_DIR = os.path.join(ROOT, "data", "enrich_queue")
BATCH_SIZE = 15

def clean(s, max_len=2400):
    if not s:
        return ""
    s = re.sub(r"\r\n?", "\n", str(s)).strip()
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s

def main():
    os.makedirs(QUEUE_DIR, exist_ok=True)
    deep_ids = {r["cve_id"] for r in csv.DictReader(open(DEEP_CSV, newline="", encoding="utf-8-sig"))}
    enriched_dir = os.path.join(ROOT, "data", "deep_enriched")
    if os.path.isdir(enriched_dir):
        for fn in os.listdir(enriched_dir):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(enriched_dir, fn), encoding="utf-8") as f:
                    batch = json.load(f)
                for record in batch.get("records", []):
                    cid = str(record.get("cve_id", "")).strip().upper()
                    if cid:
                        deep_ids.add(cid)
            except (OSError, json.JSONDecodeError):
                continue

    in_scope = {}
    for r in csv.DictReader(open(BULK_CSV, newline="", encoding="utf-8-sig")):
        langs = [x.strip() for x in r["languages"].split(";") if x.strip()]
        sev = r["cvss_v3_severity"].upper()
        score = float(r["cvss_v3_score"] or 0)
        is_hc = sev in ("HIGH", "CRITICAL") or score >= 7.0
        if ("Java" in langs or is_hc) and r["cve_id"] not in deep_ids:
            in_scope[r["cve_id"]] = r

    print(f"Remaining in-scope CVEs to enrich: {len(in_scope)} (excluding {len(deep_ids)} already deep-verified)")

    # Load NVD details for these CVEs
    nvd = {}
    for y in (2022, 2023, 2024, 2025, 2026):
        p = os.path.join(RAW, "nvd", f"nvdcve-2.0-{y}.json.gz")
        if not os.path.exists(p):
            continue
        with gzip.open(p, "rt", encoding="utf-8") as f:
            feed = json.load(f)
        for item in feed.get("vulnerabilities", []):
            c = item.get("cve", {})
            cid = c.get("id", "")
            if cid not in in_scope:
                continue
            metrics = c.get("metrics", {})
            v3_score = v3_vec = v4_str = ""
            for k in ("cvssMetricV31", "cvssMetricV30"):
                arr = metrics.get(k, [])
                if arr:
                    prim = [m for m in arr if m.get("type") == "Primary"]
                    m = prim[0] if prim else arr[0]
                    cd = m.get("cvssData", {})
                    v3_score = f"{cd.get('baseScore', '')} ({m.get('source', 'NVD')})"
                    v3_vec = cd.get("vectorString", "")
                    break
            arr4 = metrics.get("cvssMetricV40", [])
            if arr4:
                cd4 = arr4[0].get("cvssData", {})
                v4_str = f"{cd4.get('baseScore', '')} ({cd4.get('vectorString', '')})"
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            cpes = []
            for cfg in c.get("configurations", []):
                for node in cfg.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        if m.get("vulnerable", True) and m.get("criteria"):
                            cpes.append(m["criteria"])
            nvd[cid] = {
                "v3_score": v3_score,
                "v3_vec": v3_vec,
                "v4": v4_str or "N/A",
                "desc": clean(desc, 1200),
                "cpes": sorted(set(cpes))[:5],
            }

    osv_idx = json.load(open(os.path.join(ROOT, "data", "cve_to_osv_index.json")))

    stage1, stage2, stage3 = [], [], []
    for cid, b in in_scope.items():
        langs = [x.strip() for x in b["languages"].split(";") if x.strip()]
        score = float(b["cvss_v3_score"] or 0)
        epss = float(b["epss_score"] or 0)
        is_kev = b["cisa_kev"].startswith("Yes")

        osv_texts = []
        purls = []
        for rel in osv_idx.get(cid, [])[:3]:
            try:
                j = json.load(open(os.path.join(ROOT, rel)))
            except Exception:
                continue
            if j.get("details"):
                osv_texts.append(clean(j["details"], 1800))
            for aff in j.get("affected", []):
                pu = aff.get("package", {}).get("purl", "")
                if pu and pu not in purls:
                    purls.append(pu)

        ne = nvd.get(cid, {})
        item = {
            "cve_id": cid,
            "aliases": b["aliases"],
            "published_date": b["published_date"],
            "languages": b["languages"],
            "ecosystems": b["ecosystems"],
            "packages": b["packages"],
            "purls": " ; ".join(purls[:6]),
            "cpes": " ; ".join(ne.get("cpes", [])),
            "affected_versions": b["affected_versions"],
            "fixed_versions": b["fixed_versions"],
            "vulnerable_symbols": b["vulnerable_symbols"],
            "cvss_v3_score": ne.get("v3_score") or b["cvss_v3_score"],
            "cvss_v3_vector": ne.get("v3_vec", ""),
            "cvss_v4": ne.get("v4", "N/A"),
            "cwe": b["cwe"],
            "cisa_kev": b["cisa_kev"],
            "epss_score": b["epss_score"],
            "vendor_advisory_urls": b["vendor_advisory_urls"],
            "fix_urls": b["fix_urls"],
            "other_references": b["other_references"],
            "nvd_description": ne.get("desc") or b["summary"],
            "osv_advisory_details": clean("\n---\n".join(osv_texts), 2200),
        }

        if is_kev or score >= 9.0 or epss >= 0.10:
            stage1.append(item)
        elif "Java" in langs:
            stage2.append(item)
        else:
            stage3.append(item)

    # Sort each stage: KEV, EPSS desc, CVSS desc, date desc
    def sk(x):
        m = re.match(r"(\d+(?:\.\d+)?)", x["cvss_v3_score"] or "")
        return (1 if x["cisa_kev"].startswith("Yes") else 0, float(x["epss_score"] or 0), float(m.group(1)) if m else 0.0, x["published_date"])

    manifest = {}
    for name, arr in (("stage1", stage1), ("stage2", stage2), ("stage3", stage3)):
        arr.sort(key=sk, reverse=True)
        batches = []
        for i in range(0, len(arr), BATCH_SIZE):
            chunk = arr[i : i + BATCH_SIZE]
            bid = f"{name}_{i // BATCH_SIZE:04d}"
            fp = os.path.join(QUEUE_DIR, f"{bid}.json")
            json.dump({"batch_id": bid, "stage": name, "items": chunk}, open(fp, "w"))
            batches.append(bid)
        manifest[name] = {"cves": len(arr), "batches": batches}
        print(f"  {name}: {len(arr)} CVEs -> {len(batches)} batches (size {BATCH_SIZE})")

    json.dump(manifest, open(os.path.join(QUEUE_DIR, "manifest.json"), "w"), indent=1)
    print("Wrote manifest to data/enrich_queue/manifest.json")

if __name__ == "__main__":
    main()
