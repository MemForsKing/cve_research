"""Build unified 44-column reachability CSV for ALL in-scope CVEs (2022-2026):
- ALL Java CVEs (all severities)
- ALL High + Critical CVEs (CVSS >= 7.0 or HIGH/CRITICAL) for C#, JavaScript, Python, Go, COBOL

Combines:
  1. Deep Vendor-Verified records from cves_2022_2026_deep_reachability.csv (239 CVEs)
  2. Full OSV/GHSA/GoVulnDB advisory text mining (symbols, files, endpoints, workarounds, pURLs)
  3. Full NVD 2.0 feed mining (CVSS v3/v4 vectors, CWEs, CPEs, vendor advisories, patch URLs)
  4. CISA KEV + FIRST EPSS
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
OUT_CSV = os.path.join(ROOT, "cves_2022_2026_in_scope_reachability.csv")

FIELDNAMES = [
    "cve_id",
    "reachability_tier",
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
    "source_type",
    "source_urls",
    "retrieval_date",
    "field_confidence",
]

CWE_CLASS_MAP = {
    "CWE-502": ("Deserialization of Untrusted Data", "deserialization"),
    "CWE-78": ("OS Command Injection", "cmdi"),
    "CWE-77": ("Command Injection", "cmdi"),
    "CWE-89": ("SQL Injection", "sqli"),
    "CWE-22": ("Path Traversal", "pathtraversal"),
    "CWE-23": ("Relative Path Traversal", "pathtraversal"),
    "CWE-36": ("Absolute Path Traversal", "pathtraversal"),
    "CWE-79": ("Cross-Site Scripting (XSS)", "xss"),
    "CWE-918": ("Server-Side Request Forgery (SSRF)", "ssrf"),
    "CWE-611": ("XML External Entity (XXE)", "xxe"),
    "CWE-94": ("Code Injection", "codeinj"),
    "CWE-917": ("Expression Language Injection", "codeinj"),
    "CWE-1321": ("Prototype Pollution", "protopoll"),
    "CWE-1333": ("Inefficient Regular Expression Complexity (ReDoS)", "dos"),
    "CWE-400": ("Uncontrolled Resource Consumption (DoS)", "dos"),
    "CWE-770": ("Allocation of Resources Without Limits (DoS)", "dos"),
    "CWE-674": ("Uncontrolled Recursion (DoS)", "dos"),
    "CWE-444": ("HTTP Request Smuggling", "smuggling"),
    "CWE-287": ("Improper Authentication", "auth"),
    "CWE-306": ("Missing Authentication for Critical Function", "auth"),
    "CWE-863": ("Incorrect Authorization", "auth"),
    "CWE-862": ("Missing Authorization", "auth"),
    "CWE-285": ("Improper Authorization", "auth"),
    "CWE-352": ("Cross-Site Request Forgery (CSRF)", "csrf"),
    "CWE-601": ("Open Redirect", "redirect"),
    "CWE-200": ("Exposure of Sensitive Information", "infodisc"),
    "CWE-434": ("Unrestricted Upload of File with Dangerous Type", "upload"),
    "CWE-119": ("Memory Buffer Bounds Error", "memory"),
    "CWE-787": ("Out-of-Bounds Write", "memory"),
    "CWE-125": ("Out-of-Bounds Read", "memory"),
    "CWE-416": ("Use After Free", "memory"),
    "CWE-295": ("Improper Certificate Validation", "crypto"),
    "CWE-327": ("Broken or Risky Cryptographic Algorithm", "crypto"),
    "CWE-347": ("Improper Verification of Cryptographic Signature", "crypto"),
    "CWE-362": ("Race Condition", "race"),
    "CWE-367": ("TOCTOU Race Condition", "race"),
    "CWE-20": ("Improper Input Validation", "input"),
}

FILE_RE = re.compile(
    r"\b([A-Za-z0-9_./-]{2,80}\.(?:java|kt|scala|cs|cshtml|aspx|ashx|js|mjs|cjs|ts|tsx|jsx|py|go|cbl|cob|xml|yaml|yml|json|jar|dll|exe|so))\b"
)
ENDPOINT_RE = re.compile(r"(?:^|[\s`'\"(])(/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_{}.:*?-]+){0,5})")
FUNC_RE = re.compile(
    r"`([A-Za-z_][A-Za-z0-9_.$#:<>-]{2,80}(?:\(\))?)`|"
    r"\b([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,4}\.[A-Z][A-Za-z0-9_]*(?:[.#][A-Za-z_][A-Za-z0-9_]*)?)\b|"
    r"\b([A-Z][A-Za-z0-9_]{2,40}\.[A-Za-z_][A-Za-z0-9_]{2,40}\(\))"
)
CONFIG_RE = re.compile(
    r"\b([a-z][a-z0-9_-]*\.[a-z][a-z0-9_.-]{3,50})\s*(?:=|:|\bis\s+(?:set|enabled|true|false))|"
    r"`([A-Z][A-Z0-9_]{3,40})`",
)

def clean(val, max_len=1200):
    if not val:
        return ""
    s = re.sub(r"[\r\n\t]+", " ", str(val)).strip()
    s = re.sub(r"  +", " ", s)
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s

def parse_cvss_vector(vec):
    parts = {}
    for seg in (vec or "").split("/"):
        if ":" in seg:
            k, v = seg.split(":", 1)
            parts[k] = v
    return parts

def extract_section(md, headers):
    if not md:
        return ""
    pat = r"(?:^|\n)#{1,4}\s*(?:" + "|".join(headers) + r")[^\n]*\n(.*?)(?=\n#{1,4}\s|\Z)"
    m = re.search(pat, md, re.I | re.S)
    if m:
        return clean(m.group(1), 450)
    return ""

def extract_advisory_intel(text, existing_syms):
    funcs = list(existing_syms)
    seen_f = set(funcs)
    for m in FUNC_RE.finditer(text or ""):
        cand = m.group(1) or m.group(2) or m.group(3) or ""
        if not cand or len(cand) < 4 or cand.startswith("http") or cand.startswith("CVE-"):
            continue
        if re.match(r"^\d+(\.\d+)+$", cand):
            continue
        if cand.lower() in ("true", "false", "null", "none", "http", "https", "json", "html", "utf-8"):
            continue
        if cand not in seen_f:
            seen_f.add(cand)
            funcs.append(cand)
            if len(funcs) >= 12:
                break

    files = []
    seen_fi = set()
    for m in FILE_RE.finditer(text or ""):
        f = m.group(1)
        if f.startswith("http") or "://" in f:
            continue
        if f not in seen_fi:
            seen_fi.add(f)
            files.append(f)
            if len(files) >= 8:
                break

    endpoints = []
    seen_ep = set()
    for m in ENDPOINT_RE.finditer(text or ""):
        ep = m.group(1)
        if len(ep) < 3 or ep.startswith(("/usr/", "/etc/", "/var/", "/tmp/", "/home/", "/opt/", "/lib/")):
            continue
        if any(ep.endswith(ext) for ext in (".java", ".py", ".go", ".cs", ".js", ".ts", ".md", ".txt")):
            continue
        if ep not in seen_ep:
            seen_ep.add(ep)
            endpoints.append(ep)
            if len(endpoints) >= 6:
                break

    configs = []
    seen_cf = set()
    for m in CONFIG_RE.finditer(text or ""):
        cf = m.group(1) or m.group(2) or ""
        if cf and cf not in seen_cf and not cf.startswith(("CVE_", "GHSA_", "CWE_")):
            seen_cf.add(cf)
            configs.append(cf)
            if len(configs) >= 6:
                break

    return funcs, files, endpoints, configs

def presence_for(langs, ecos, pkgs, cpes):
    parts = []
    if "Maven" in ecos or "Java" in langs:
        parts.append("Check pom.xml / build.gradle / gradle.lockfile and deployed WEB-INF/lib or fat-JAR MANIFEST.MF for affected Maven coordinates/versions")
    if "NuGet" in ecos or "C#" in langs:
        parts.append("Check *.csproj / packages.lock.json / *.deps.json and deployed *.dll assembly versions for affected NuGet/.NET packages")
    if "npm" in ecos or "JavaScript" in langs:
        parts.append("Check package.json / package-lock.json / yarn.lock / pnpm-lock.yaml and node_modules/<pkg>/package.json")
    if "PyPI" in ecos or "Python" in langs:
        parts.append("Check requirements.txt / poetry.lock / pyproject.toml / Pipfile.lock and `pip list` / site-packages metadata")
    if "Go" in ecos or "Go" in langs:
        parts.append("Check go.mod / go.sum and compiled binary module table via `go version -m <binary>`")
    if "COBOL" in langs:
        parts.append("Check installed COBOL compiler/runtime or CICS TX / TXSeries / Visual COBOL product version and fix-pack level")
    if pkgs:
        parts.append("Target packages: " + " ; ".join(pkgs[:5]))
    elif cpes:
        parts.append("Target CPEs: " + " ; ".join(cpes[:4]))
    return " ; ".join(parts)

def build_conditions(pkgs, aff, fixed, funcs, endpoints, configs, cvss_p, cwe_tag, cwe_label, os_note, workarounds):
    pkg_str = pkgs[0] if pkgs else "affected component"
    av = cvss_p.get("AV", "N")
    pr = cvss_p.get("PR", "N")
    ui = cvss_p.get("UI", "N")
    ac = cvss_p.get("AC", "L")

    reach = [f"(1) Application or environment runs an affected version of {pkg_str} ({aff or 'see affected_versions'})"]
    if funcs:
        reach.append(f"(2) Application code path invokes or exposes vulnerable symbol(s): {', '.join(funcs[:4])}")
    elif endpoints:
        reach.append(f"(2) Vulnerable endpoint/route ({', '.join(endpoints[:3])}) is enabled and reachable")
    else:
        reach.append(f"(2) The vulnerable feature/component of {pkg_str} is active and reachable from attacker-controlled input")

    if av == "N":
        reach.append("(3) Component processes untrusted network input" + (" (requires authentication)" if pr in ("L", "H") else " (unauthenticated)"))
    elif av == "L":
        reach.append("(3) Attacker has local access or can supply local files/environment variables to the process")
    elif av == "A":
        reach.append("(3) Attacker has adjacent network access to the service")
    if ui == "R":
        reach.append("(4) Victim user interaction is triggered (e.g., opening crafted file/link)")
    if os_note:
        reach.append(f"(5) Runtime matches platform precondition: {os_note}")

    not_reach = [
        f"(1) Upgraded to fixed version ({fixed or 'patched release'}) or component not present in runtime artifact/SBOM",
        f"(2) Vulnerable symbol/feature ({', '.join(funcs[:3]) if funcs else 'affected code path'}) is never imported, invoked, or enabled in the application",
    ]
    if cwe_tag in ("sqli", "cmdi", "codeinj", "deserialization", "pathtraversal", "ssrf", "xxe", "xss", "upload", "dos", "protopoll"):
        not_reach.append(f"(3) All inputs reaching {pkg_str} are strictly trusted/static/hardcoded and cannot be controlled by an adversary")
    if av == "N" and pr in ("L", "H"):
        not_reach.append("(4) Access restricted strictly to trusted administrators with network isolation")
    if os_note:
        not_reach.append(f"(5) Deployed exclusively on unaffected OS/platform (outside {os_note})")
    if workarounds:
        not_reach.append("(6) Vendor-documented workaround/mitigation is verified active")

    inconclusive = [
        f"(1) {pkg_str} appears only as a transitive dependency and call-graph reachability to vulnerable code cannot be proven statically",
        "(2) Configuration flags, feature toggles, or deployment exposure (proxy/WAF/auth) are managed externally outside source control",
        "(3) Input trust boundary (whether attacker-controlled data reaches the sink) requires runtime/dataflow verification",
    ]

    vex = "vulnerable_code_not_in_execute_path ; vulnerable_code_cannot_be_controlled_by_adversary"
    if workarounds:
        vex += " ; inline_mitigations_already_exist"

    return " ".join(reach), " ".join(not_reach), " ".join(inconclusive), vex

def main():
    print("Loading deep-dive verified records...")
    deep_by_cve = {}
    with open(DEEP_CSV, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            deep_by_cve[r["cve_id"]] = r
    print(f"Loaded {len(deep_by_cve)} deep vendor-verified records")

    enriched_by_cve = {}
    enrich_dir = os.path.join(ROOT, "data", "deep_enriched")
    if os.path.isdir(enrich_dir):
        for fn in sorted(os.listdir(enrich_dir)):
            if not fn.endswith(".json"):
                continue
            try:
                j = json.load(open(os.path.join(enrich_dir, fn)))
                is_web = bool(j.get("web_verified"))
                for rec in j.get("records", []):
                    rcid = clean(rec.get("cve_id", ""), 40).upper()
                    if rcid and rcid not in deep_by_cve:
                        rec["_web_verified"] = is_web
                        rec["_source_batch"] = j.get("batch_id", "")
                        enriched_by_cve[rcid] = rec
            except Exception:
                continue
    print(f"Loaded {len(enriched_by_cve)} LLM-synthesized/web-verified advisory records")

    print("Filtering bulk CSV for ALL Java + High/Critical other languages...")
    in_scope_bulk = {}
    with open(BULK_CSV, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            langs = [x.strip() for x in r["languages"].split(";") if x.strip()]
            sev = r["cvss_v3_severity"].upper()
            score = float(r["cvss_v3_score"] or 0)
            is_hc = sev in ("HIGH", "CRITICAL") or score >= 7.0
            if "Java" in langs or is_hc:
                in_scope_bulk[r["cve_id"]] = r
    print(f"In-scope CVEs from bulk: {len(in_scope_bulk)}")

    print("Indexing NVD 2.0 details (vectors, v4, CPEs, full descriptions) for in-scope CVEs...")
    nvd_extra = {}
    for y in (2022, 2023, 2024, 2025, 2026):
        p = os.path.join(RAW, "nvd", f"nvdcve-2.0-{y}.json.gz")
        if not os.path.exists(p):
            continue
        with gzip.open(p, "rt", encoding="utf-8") as f:
            feed = json.load(f)
        for item in feed.get("vulnerabilities", []):
            c = item.get("cve", {})
            cid = c.get("id", "")
            if cid not in in_scope_bulk or cid in deep_by_cve or cid in enriched_by_cve:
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
            vendors = set()
            for cfg in c.get("configurations", []):
                for node in cfg.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        if m.get("vulnerable", True):
                            crit = m.get("criteria", "")
                            if crit:
                                cpes.append(crit)
                                pts = crit.split(":")
                                if len(pts) >= 4 and pts[3] not in ("*", "-"):
                                    vendors.add(pts[3])
            exploit_refs = [ref.get("url", "") for ref in c.get("references", []) if "Exploit" in ref.get("tags", [])]
            nvd_extra[cid] = {
                "v3_score": v3_score,
                "v3_vec": v3_vec,
                "v4": v4_str or "N/A",
                "desc": desc,
                "cpes": sorted(set(cpes))[:6],
                "vendors": sorted(vendors)[:4],
                "exploit_refs": exploit_refs[:2],
            }

    print("Loading OSV index for advisory mining...")
    osv_idx = json.load(open(os.path.join(ROOT, "data", "cve_to_osv_index.json")))

    rows = []
    tier_counts = collections.Counter()
    lang_counts = collections.Counter()

    for cid, b in in_scope_bulk.items():
        if cid in deep_by_cve:
            d = dict(deep_by_cve[cid])
            d["reachability_tier"] = "Deep Vendor-Verified"
            d["source_type"] = "Curated primary vendor-verified"
            d["source_urls"] = " ; ".join(filter(None, [
                d.get("vendor_advisory_url", ""),
                d.get("fix_commit_url", ""),
                d.get("other_references", ""),
            ]))[:1200]
            d["retrieval_date"] = d.get("retrieval_date", "")
            d["field_confidence"] = d.get("research_confidence", "High")
            rows.append({k: d.get(k, "") for k in FIELDNAMES})
            tier_counts["Deep Vendor-Verified"] += 1
            lang_counts[d.get("language", "")] += 1
            continue

        if cid in enriched_by_cve:
            is_web = bool(enriched_by_cve[cid].get("_web_verified"))
            source_batch = enriched_by_cve[cid].get("_source_batch", "")
            batch_number = re.search(r"(?:stage1|stage2|stage3)_(\d+)$", source_batch)
            is_reconstructed = (
                source_batch.startswith("stage2_")
                or source_batch.startswith("stage3_")
                or (
                    source_batch.startswith("stage1_")
                    and batch_number is not None
                    and int(batch_number.group(1)) >= 188
                )
            )
            er = {k: clean(enriched_by_cve[cid].get(k, ""), 1200) for k in FIELDNAMES}
            er["cve_id"] = cid
            if is_web:
                er["reachability_tier"] = "Deep Vendor-Verified"
            elif is_reconstructed:
                er["reachability_tier"] = "Local Advisory-Synthesized"
            else:
                er["reachability_tier"] = "Deep Advisory-Synthesized"
            er["epss_score"] = b["epss_score"]
            er["epss_percentile"] = b["epss_percentile"]
            if b["cisa_kev"].startswith("Yes"):
                er["cisa_kev"] = b["cisa_kev"]
            if er.get("vendor_advisory_url", "").strip() in ("https://", 'https://"'):
                er["vendor_advisory_url"] = ""
            if er.get("source_urls", "").strip() in ("https://", 'https://"'):
                er["source_urls"] = ""
            rows.append(er)
            tier_counts[er["reachability_tier"]] += 1
            lang_counts[er.get("language", "")] += 1
            continue

        # Mine local OSV advisories for this CVE
        osv_details_list = []
        osv_summary = ""
        purls = []
        osv_syms = [s.strip() for s in b["vulnerable_symbols"].split(";") if s.strip()]
        for rel in osv_idx.get(cid, [])[:4]:
            full = os.path.join(ROOT, rel)
            try:
                j = json.load(open(full))
            except Exception:
                continue
            if not osv_summary and j.get("summary"):
                osv_summary = j["summary"].strip()
            if j.get("details"):
                osv_details_list.append(j["details"])
            for aff in j.get("affected", []):
                purl = aff.get("package", {}).get("purl", "")
                if purl and purl not in purls:
                    purls.append(purl)

        ne = nvd_extra.get(cid, {})
        full_desc = ne.get("desc") or b["summary"]
        osv_md = "\n\n".join(osv_details_list)
        combined_text = (osv_summary + "\n" + osv_md + "\n" + full_desc).strip()

        funcs, files, endpoints, configs = extract_advisory_intel(combined_text, osv_syms)
        workarounds = extract_section(osv_md, ["Workarounds?", "Mitigations?"])
        impact_sec = extract_section(osv_md, ["Impact", "Summary", "Description"])

        # Determine language & category
        langs = [x.strip() for x in b["languages"].split(";") if x.strip()]
        ecos = [x.strip() for x in b["ecosystems"].split(";") if x.strip()]
        primary_lang = "Multi" if len(langs) > 1 else (langs[0] if langs else "Unknown")
        pkgs = [x.strip() for x in b["packages"].split(";") if x.strip()]
        cpes = ne.get("cpes", [])

        if any(e in ecos for e in ("Maven", "npm", "PyPI", "Go", "NuGet")):
            sw_cat = "Library/Framework"
        elif "COBOL" in langs:
            sw_cat = "Vendor Product ; Language Runtime/Stdlib"
        else:
            sw_cat = "Vendor Product / Runtime"

        # CWE classification
        cwe_list = [x.strip() for x in b["cwe"].split(";") if x.strip()]
        cwe_label, cwe_tag = "Security Vulnerability", "generic"
        cwe_enriched = []
        for cw in cwe_list:
            if cw in CWE_CLASS_MAP:
                lbl, tg = CWE_CLASS_MAP[cw]
                if cwe_tag == "generic":
                    cwe_label, cwe_tag = lbl, tg
                cwe_enriched.append(f"{cw} {lbl}")
            else:
                cwe_enriched.append(cw)

        # CVSS vector breakdown
        v3_vec = ne.get("v3_vec", "")
        cvss_p = parse_cvss_vector(v3_vec)
        av_map = {"N": "Network (remote)", "A": "Adjacent network", "L": "Local", "P": "Physical"}
        pr_map = {"N": "No authentication required", "L": "Low-privilege authentication required", "H": "High-privilege authentication required"}
        ui_map = {"N": "No user interaction", "R": "User interaction required"}
        ac_map = {"L": "Low attack complexity", "H": "High attack complexity (requires specific preconditions/race)"}

        attacker_req = " ; ".join(filter(None, [
            av_map.get(cvss_p.get("AV", "")),
            pr_map.get(cvss_p.get("PR", "")),
            ui_map.get(cvss_p.get("UI", "")),
            ac_map.get(cvss_p.get("AC", "")),
        ])) or "See CVSS vector and advisory"

        # OS / platform mentions
        os_hits = []
        for plat in ("Windows", "Linux", "macOS"):
            if re.search(rf"\b{plat}\b", combined_text, re.I):
                os_hits.append(plat)
        os_note = ", ".join(os_hits) if os_hits else ""

        runtime_pre = f"Affected version deployed ({b['affected_versions'] or 'see advisory'})"
        if os_note:
            runtime_pre += f" ; OS/platform mentioned in advisory: {os_note}"
        if cvss_p.get("AC") == "H":
            runtime_pre += " ; High attack complexity (non-default config or timing precondition likely)"

        # Package identifiers
        pkg_ids = purls[:6] + [p for p in pkgs[:6] if p not in purls] + cpes[:3]
        vendor = " ; ".join(ne.get("vendors", [])) or (pkgs[0].split(":")[1].split("/")[0] if pkgs and ":" in pkgs[0] else "See advisory")
        component = pkgs[0] if pkgs else (cpes[0].split(":")[4] if cpes and len(cpes[0].split(":")) > 4 else cid)

        reach_c, not_reach_c, inconcl_c, vex_j = build_conditions(
            pkgs, b["affected_versions"], b["fixed_versions"], funcs, endpoints, configs,
            cvss_p, cwe_tag, cwe_label, os_note, workarounds
        )

        # Static detection patterns
        pats = []
        if pkgs:
            pats.append(f"SCA manifest/lockfile check for {pkgs[0]}")
        if funcs:
            pats.append("Grep source/bytecode for symbols: " + ", ".join(funcs[:4]))
        if configs:
            pats.append("Grep configs for keys: " + ", ".join(configs[:4]))
        if endpoints:
            pats.append("Audit routes/handlers for: " + ", ".join(endpoints[:3]))

        # Public exploit signal
        if b["cisa_kev"].startswith("Yes"):
            pub_exp = f"Yes (CISA KEV {b['cisa_kev']})"
        elif ne.get("exploit_refs"):
            pub_exp = f"Yes (NVD Exploit ref: {ne['exploit_refs'][0]})"
        else:
            pub_exp = "Unknown (no KEV/NVD Exploit tag)"

        has_advisory_intel = bool(osv_md or funcs or workarounds)
        tier = "Advisory-Extracted" if has_advisory_intel else "NVD-Baseline"
        conf = "Medium" if has_advisory_intel else "Low"

        title = clean(osv_summary or (full_desc.split(". ")[0] if full_desc else cid), 180)
        entry_pts = " ; ".join(
            ([f"Endpoints: {', '.join(endpoints[:4])}"] if endpoints else [])
            + ([f"Public API/symbols: {', '.join(funcs[:4])}"] if funcs else [])
            + ([f"Attack vector: {av_map.get(cvss_p.get('AV', ''), 'See advisory')}"] if cvss_p.get("AV") else [])
        ) or "See vendor advisory"

        req_cfg = (
            f"Config keys referenced: {', '.join(configs[:5])}" if configs
            else ("Non-default/specific preconditions indicated (CVSS AC:H)" if cvss_p.get("AC") == "H" else "Not explicitly specified in automated advisory extract; check vendor advisory")
        )

        row = {
            "cve_id": cid,
            "reachability_tier": tier,
            "aliases": b["aliases"],
            "title": title,
            "language": primary_lang,
            "software_category": sw_cat,
            "ecosystem": b["ecosystems"],
            "vendor_maintainer": clean(vendor, 120),
            "component": clean(component, 140),
            "package_identifiers": clean(" ; ".join(pkg_ids[:8]), 400),
            "affected_versions": clean(b["affected_versions"], 350),
            "fixed_versions": clean(b["fixed_versions"], 300),
            "published_date": b["published_date"],
            "cvss_v3_score": ne.get("v3_score") or b["cvss_v3_score"],
            "cvss_v3_vector": v3_vec,
            "cvss_v4": ne.get("v4", "N/A"),
            "cwe": " ; ".join(cwe_enriched) or b["cwe"],
            "cisa_kev": b["cisa_kev"],
            "epss_score": b["epss_score"],
            "epss_percentile": b["epss_percentile"],
            "public_exploit": clean(pub_exp, 200),
            "vulnerability_class": cwe_label,
            "technical_description": clean(full_desc, 500),
            "root_cause": clean(impact_sec or full_desc, 350),
            "vulnerable_functions_methods": clean(" ; ".join(funcs), 350) if funcs else "Not explicitly named in OSV/NVD summary; inspect fix commit / vendor advisory",
            "entry_points_attack_surface": clean(entry_pts, 300),
            "vulnerable_files_classes_artifacts": clean(" ; ".join(files), 300) if files else "See package_identifiers / fix_commit_url",
            "presence_indicators": clean(presence_for(langs, ecos, pkgs, cpes), 450),
            "required_configuration": clean(req_cfg, 300),
            "default_config_vulnerable": "Unknown (check advisory)" if cvss_p.get("AC") != "H" else "Likely No / Conditional (CVSS AC:H; verify advisory)",
            "runtime_environment_preconditions": clean(runtime_pre, 300),
            "attacker_input_requirements": clean(attacker_req, 250),
            "reachable_conditions": clean(reach_c, 600),
            "not_reachable_conditions": clean(not_reach_c, 600),
            "inconclusive_conditions": clean(inconcl_c, 500),
            "static_detection_patterns": clean(" ; ".join(pats), 400),
            "runtime_verification": clean(f"Verify deployed version of {component} in runtime SBOM/SBOM-at-rest and confirm whether affected endpoint/feature is active", 250),
            "mitigations_workarounds": clean(workarounds, 400) if workarounds else (f"Upgrade to {b['fixed_versions']}" if b["fixed_versions"] else "Apply vendor patch or restrict untrusted input"),
            "vex_justification": vex_j,
            "vendor_advisory_url": "" if b["vendor_advisory_urls"].strip() in ("https://", 'https://"') else b["vendor_advisory_urls"],
            "fix_commit_url": b["fix_urls"] or "Unknown",
            "other_references": b["other_references"],
            "research_confidence": conf,
            "research_notes": f"Automated extraction from {b['data_source']} (OSV/GHSA/NVD). Verify edge cases against vendor_advisory_url/fix_commit_url.",
            "source_type": "OSV/GHSA/NVD local automated extraction",
            "source_urls": " ; ".join(filter(None, [
                "" if b["vendor_advisory_urls"].strip() in ("https://", 'https://"') else b["vendor_advisory_urls"],
                b["fix_urls"], b["other_references"],
            ]))[:1200],
            "retrieval_date": "",
            "field_confidence": conf,
        }
        rows.append(row)
        tier_counts[tier] += 1
        lang_counts[primary_lang] += 1

    # Sort: Deep Vendor-Verified first, then KEV, then published_date desc, then CVSS desc
    def sort_key(r):
        tier_rank = {
            "Deep Vendor-Verified": 4,
            "Deep Advisory-Synthesized": 3,
            "Local Advisory-Synthesized": 2,
            "Advisory-Extracted": 1,
        }.get(r["reachability_tier"], 0)
        kev_rank = 1 if r["cisa_kev"].startswith("Yes") else 0
        m = re.match(r"(\d+(?:\.\d+)?)", r["cvss_v3_score"] or "")
        sc = float(m.group(1)) if m else 0.0
        return (tier_rank, kev_rank, r["published_date"], sc)

    rows.sort(key=sort_key, reverse=True)

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDNAMES)
        w.writeheader()
        w.writerows(rows)

    size_mb = os.path.getsize(OUT_CSV) / (1024 * 1024)
    print(f"\nWrote {len(rows)} rows to {OUT_CSV} ({size_mb:.2f} MB)")
    print("By reachability_tier:", dict(tier_counts))
    print("By primary language:", dict(lang_counts))
    with_funcs = sum(1 for r in rows if not r["vulnerable_functions_methods"].startswith("Not explicitly named"))
    with_files = sum(1 for r in rows if not r["vulnerable_files_classes_artifacts"].startswith("See package"))
    with_wk = sum(1 for r in rows if not r["mitigations_workarounds"].startswith(("Upgrade to", "Apply vendor")))
    print(f"Rows with extracted/verified symbols/functions: {with_funcs}/{len(rows)}")
    print(f"Rows with extracted/verified file/class artifacts: {with_files}/{len(rows)}")
    print(f"Rows with vendor-extracted workarounds/mitigations: {with_wk}/{len(rows)}")

if __name__ == "__main__":
    main()
