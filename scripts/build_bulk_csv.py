"""Build Tier 1 bulk CSV: cves_2022_2026_bulk.csv from OSV (Maven, npm, PyPI, Go, NuGet), NVD (2022-2026), KEV, and EPSS."""
import collections
import csv
from defang import strip_and_collect_rows, write_links_csv
import gzip
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
OUT_CSV = os.path.join(ROOT, "cves_2022_2026_bulk.csv")

ECO_TO_LANG = {
    "Maven": "Java",
    "npm": "JavaScript",
    "PyPI": "Python",
    "Go": "Go",
    "NuGet": "C#",
}

CSHARP_CPE_TOKENS = {
    "microsoft:.net", "microsoft:dotnet", "microsoft:asp.net", "microsoft:aspnet",
    "microsoft:entity_framework", "microsoft:signalr", "microsoft:blazor",
    "microsoft:nuget", "microsoft:visual_studio", "microsoft:exchange_server",
    "microsoft:sharepoint", "microsoft:internet_information_services",
    "microsoft:powershell", "microsoft:azure_devops", "microsoft:dynamics_365",
    "progress:moveit", "progress:telerik", "progress:sitefinity", "progress:ws_ftp",
    "connectwise:screenconnect", "veeam:backup", "veeam:veeam_backup",
    "sitecore:", "umbraco:", "kentico:", "devexpress:", "nopcommerce:",
    "jellyfin:jellyfin", "mono-project:mono", "orchardcore:", "dnnsoftware:",
    "bitwarden:server", "duendesoftware:", "identityserver:", "newtonsoft:",
    "restsharp:", "nlog:", "serilog:", "automapper:", "sharpziplib:",
    "icsharpcode:", "bouncycastle:", "mailkit:", "anglesharp:",
    "epplus:", "itextsharp:", "hangfire:", "nancyfx:", "servicestack:",
    "microsoft:system.", "microsoft:microsoft.aspnetcore", "microsoft:microsoft.identitymodel",
    "microsoft:microsoft.data.sqlclient", "microsoft:microsoft.extensions.",
}

JAVA_CPE_TOKENS = {
    "oracle:jdk", "oracle:jre", "oracle:java_se", "openjdk", "eclipse:temurin",
    "apache:tomcat", "apache:struts", "apache:log4j", "apache:activemq", "apache:kafka",
    "apache:spark", "apache:solr", "apache:camel", "apache:shiro", "apache:ofbiz",
    "apache:tika", "apache:poi", "apache:avro", "apache:parquet", "apache:mina",
    "apache:dubbo", "apache:hugegraph", "apache:commons", "apache:ivy", "apache:xalan",
    "vmware:spring", "pivotal_software:spring", "broadcom:spring", "spring_framework",
    "spring_boot", "spring_security", "spring_cloud", "eclipse:jetty", "netty:netty",
    "redhat:undertow", "atlassian:confluence", "atlassian:jira", "atlassian:bitbucket",
    "jenkins:jenkins", "jetbrains:teamcity", "oracle:weblogic", "fortra:goanywhere",
    "crushftp:crushftp", "cleo:harmony", "cleo:vltrader", "cleo:lexicom",
    "solarwinds:web_help_desk", "sap:netweaver", "wso2:", "igniterealtime:openfire",
    "metabase:metabase", "fasterxml:jackson", "qos:logback", "snakeyaml", "xstream",
    "h2database", "google:guava",
}

JS_CPE_TOKENS = {
    "nodejs:node.js", "vercel:next.js", "vitejs:vite", "expressjs:express",
    "facebook:react", "webpack:webpack", "electronjs:electron", "vuejs:vue",
    "angularjs:angular", "jquery:jquery", "axios:axios", "lodash:lodash",
}

PYTHON_CPE_TOKENS = {
    "python:python", "djangoproject:django", "palletsprojects:flask",
    "palletsprojects:werkzeug", "palletsprojects:jinja", "aio-libs:aiohttp",
    "encode:starlette", "fastapi", "tornadoweb:tornado", "twisted:twisted",
    "gunicorn:gunicorn", "pytorch:pytorch", "keras:keras", "tensorflow:tensorflow",
    "huggingface:transformers", "langchain", "mlflow:mlflow", "gradio_project:gradio",
    "apache:airflow", "apache:superset", "redhat:ansible", "jupyter:", "pillow:pillow",
    "pypa:pip", "pypa:setuptools", "urllib3:urllib3", "python-requests:requests",
    "paramiko:paramiko", "cryptography.io:cryptography",
}

GO_CPE_TOKENS = {
    "golang:go", "kubernetes:kubernetes", "docker:docker", "mobyproject:moby",
    "linuxfoundation:runc", "opencontainers:runc", "linuxfoundation:containerd",
    "containerd:containerd", "helm:helm", "argoproj:argo_cd", "minio:minio",
    "ollama:ollama", "traefik:traefik", "prometheus:prometheus", "hashicorp:vault",
    "hashicorp:consul", "hashicorp:nomad", "hashicorp:terraform", "etcd:etcd",
    "istio:istio", "coredns:coredns", "cilium:cilium", "caddyserver:caddy",
    "grafana:grafana",
}

COBOL_RE = re.compile(
    r"\b(cobol|gnucobol|visual\s+cobol|netcobol|iscobol|opencobol|enterprise\s+cobol|"
    r"cics\s+tx|cics\s+ts|txseries|micro\s+focus\s+enterprise\s+server|cobol\s+server)\b",
    re.IGNORECASE,
)

def load_kev():
    kev = {}
    p = os.path.join(RAW, "kev.json")
    if os.path.exists(p):
        j = json.load(open(p))
        for v in j.get("vulnerabilities", []):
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

def load_osv_by_cve():
    idx_path = os.path.join(ROOT, "data", "cve_to_osv_index.json")
    idx = json.load(open(idx_path))
    data = {}
    for cve, paths in idx.items():
        aliases = set()
        langs = set()
        ecos = set()
        pkgs = set()
        affected_ranges = []
        fixed_vers = set()
        symbols = set()
        advisories = set()
        fixes = set()
        summary = ""
        for rel in paths:
            full = os.path.join(ROOT, rel)
            try:
                j = json.load(open(full))
            except Exception:
                continue
            oid = j.get("id", "")
            if oid and oid != cve:
                aliases.add(oid)
            for al in j.get("aliases", []):
                if al != cve:
                    aliases.add(al)
            if not summary and j.get("summary"):
                summary = j["summary"].strip()
            for ref in j.get("references", []):
                url = ref.get("url", "")
                rtype = ref.get("type", "")
                if not url:
                    continue
                if rtype in ("ADVISORY", "REPORT"):
                    advisories.add(url)
                elif rtype == "FIX":
                    fixes.add(url)
            for aff in j.get("affected", []):
                pkg = aff.get("package", {})
                eco = pkg.get("ecosystem", "")
                name = pkg.get("name", "")
                if eco in ECO_TO_LANG:
                    langs.add(ECO_TO_LANG[eco])
                    ecos.add(eco)
                if name:
                    pkgs.add(f"{eco}:{name}" if eco else name)
                for rng in aff.get("ranges", []):
                    intro = None
                    for ev in rng.get("events", []):
                        if "introduced" in ev:
                            intro = ev["introduced"]
                        if "fixed" in ev:
                            fv = ev["fixed"]
                            fixed_vers.add(f"{name}:{fv}" if name else fv)
                            affected_ranges.append(f"{name}[>={intro or '0'},<{fv}]")
                            intro = None
                        elif "last_affected" in ev:
                            la = ev["last_affected"]
                            affected_ranges.append(f"{name}[>={intro or '0'},<={la}]")
                            intro = None
                    if intro is not None:
                        affected_ranges.append(f"{name}[>={intro}]")
                es = aff.get("ecosystem_specific", {})
                for imp in es.get("imports", []):
                    ipath = imp.get("path", "")
                    syms = imp.get("symbols", [])
                    if syms:
                        for s in syms[:15]:
                            symbols.add(f"{ipath}.{s}" if ipath else s)
                    elif ipath:
                        symbols.add(ipath)
        if langs:
            data[cve] = {
                "aliases": sorted(aliases),
                "langs": langs,
                "ecos": ecos,
                "pkgs": sorted(pkgs)[:12],
                "affected_ranges": sorted(set(affected_ranges))[:12],
                "fixed_vers": sorted(fixed_vers)[:12],
                "symbols": sorted(symbols)[:25],
                "advisories": sorted(advisories)[:5],
                "fixes": sorted(fixes)[:5],
                "summary": summary,
            }
    return data

def extract_cpes(cve_obj):
    cpes = []
    for cfg in cve_obj.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable", True):
                    crit = m.get("criteria", "")
                    if crit:
                        cpes.append((
                            crit,
                            m.get("versionStartIncluding", ""),
                            m.get("versionStartExcluding", ""),
                            m.get("versionEndIncluding", ""),
                            m.get("versionEndExcluding", ""),
                        ))
    return cpes

def classify_nvd(cve_obj, cpes):
    langs = set()
    matched_pkgs = set()
    desc_en = ""
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            desc_en = d.get("value", "")
            break

    if COBOL_RE.search(desc_en):
        langs.add("COBOL")

    for crit, *_ in cpes:
        parts = crit.split(":")
        if len(parts) < 5:
            continue
        vendor = parts[3].lower()
        product = parts[4].lower()
        vp = f"{vendor}:{product}"

        if COBOL_RE.search(vp):
            langs.add("COBOL")
            matched_pkgs.add(vp)
        if any(tok in vp for tok in CSHARP_CPE_TOKENS):
            langs.add("C#")
            matched_pkgs.add(vp)
        if any(tok in vp for tok in JAVA_CPE_TOKENS):
            langs.add("Java")
            matched_pkgs.add(vp)
        if any(tok in vp for tok in JS_CPE_TOKENS):
            langs.add("JavaScript")
            matched_pkgs.add(vp)
        if any(tok in vp for tok in PYTHON_CPE_TOKENS):
            langs.add("Python")
            matched_pkgs.add(vp)
        if any(tok in vp for tok in GO_CPE_TOKENS):
            langs.add("Go")
            matched_pkgs.add(vp)

    return langs, sorted(matched_pkgs)[:10], desc_en

def get_cvss(cve_obj):
    metrics = cve_obj.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        arr = metrics.get(key, [])
        if arr:
            primary = [m for m in arr if m.get("type") == "Primary"]
            m = primary[0] if primary else arr[0]
            cd = m.get("cvssData", {})
            return str(cd.get("baseScore", "")), str(cd.get("baseSeverity", ""))
    return "", ""

def get_cwes(cve_obj):
    cwes = []
    for w in cve_obj.get("weaknesses", []):
        for d in w.get("description", []):
            val = d.get("value", "")
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)
    return " ; ".join(cwes[:3])

def clean_cell(s, max_len=600):
    if not s:
        return ""
    s = re.sub(r"[\r\n\t]+", " ", str(s)).strip()
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s

def main():
    print("Loading KEV, EPSS, OSV...")
    kev = load_kev()
    epss = load_epss()
    osv_map = load_osv_by_cve()
    print(f"KEV={len(kev)} EPSS={len(epss)} OSV_CVEs={len(osv_map)}")

    rows = []
    lang_counts = collections.Counter()
    year_counts = collections.Counter()

    for year in (2022, 2023, 2024, 2025, 2026):
        path = os.path.join(RAW, "nvd", f"nvdcve-2.0-{year}.json.gz")
        if not os.path.exists(path):
            continue
        with gzip.open(path, "rt", encoding="utf-8") as f:
            feed = json.load(f)
        for item in feed.get("vulnerabilities", []):
            c = item.get("cve", {})
            cid = c.get("id", "")
            status = c.get("vulnStatus", "")
            if status == "Rejected":
                continue
            pub = c.get("published", "")[:10]
            if not pub or pub < "2022-01-01" or pub > "2026-12-31":
                continue

            osv = osv_map.get(cid)
            cpes = extract_cpes(c)
            nvd_langs, nvd_pkgs, desc_en = classify_nvd(c, cpes)

            langs = set(nvd_langs)
            ecos = set()
            pkgs = list(nvd_pkgs)
            aff_ranges = []
            fixed_vers = []
            symbols = []
            aliases = []
            adv_urls = []
            fix_urls = []
            other_urls = []

            if osv:
                langs |= osv["langs"]
                ecos |= osv["ecos"]
                pkgs = osv["pkgs"] + [p for p in pkgs if p not in osv["pkgs"]]
                aff_ranges = osv["affected_ranges"]
                fixed_vers = osv["fixed_vers"]
                symbols = osv["symbols"]
                aliases = osv["aliases"]
                adv_urls.extend(osv["advisories"])
                fix_urls.extend(osv["fixes"])

            if not langs:
                continue

            if not ecos:
                ecos.add("NVD/CPE")

            if not aff_ranges and cpes:
                seen_r = set()
                for crit, vsi, vse, vei, vee in cpes[:10]:
                    parts = crit.split(":")
                    vp = f"{parts[3]}:{parts[4]}" if len(parts) >= 5 else crit
                    ver = parts[5] if len(parts) >= 6 else "*"
                    bounds = []
                    if vsi: bounds.append(f">={vsi}")
                    if vse: bounds.append(f">{vse}")
                    if vei: bounds.append(f"<={vei}")
                    if vee:
                        bounds.append(f"<{vee}")
                        fixed_vers.append(f"{vp}:{vee}")
                    if bounds:
                        r = f"{vp}[{','.join(bounds)}]"
                    elif ver not in ("*", "-", ""):
                        r = f"{vp}=={ver}"
                    else:
                        r = f"{vp}[*]"
                    if r not in seen_r:
                        seen_r.add(r)
                        aff_ranges.append(r)

            for ref in c.get("references", []):
                url = ref.get("url", "")
                tags = set(ref.get("tags", []))
                if not url:
                    continue
                if "Vendor Advisory" in tags:
                    if url not in adv_urls:
                        adv_urls.append(url)
                elif "Patch" in tags:
                    if url not in fix_urls:
                        fix_urls.append(url)
                else:
                    if url not in other_urls and len(other_urls) < 4:
                        other_urls.append(url)

            score, sev = get_cvss(c)
            cwes = get_cwes(c)
            kev_date = kev.get(cid, "")
            kev_str = f"Yes ({kev_date})" if kev_date else "No"
            ep_score, ep_pct = epss.get(cid, ("", ""))

            src = "GoVulnDB+NVD" if (osv and symbols) else ("OSV+NVD" if osv else "NVD-CPE")
            summary = desc_en or (osv["summary"] if osv else "")

            rows.append({
                "cve_id": cid,
                "aliases": " ; ".join(aliases[:6]),
                "published_date": pub,
                "last_modified": c.get("lastModified", "")[:10],
                "vuln_status": status,
                "languages": " ; ".join(sorted(langs)),
                "ecosystems": " ; ".join(sorted(ecos)),
                "packages": " ; ".join(pkgs[:8]),
                "affected_versions": " ; ".join(aff_ranges[:8]),
                "fixed_versions": " ; ".join(sorted(set(fixed_vers))[:8]),
                "vulnerable_symbols": " ; ".join(symbols[:20]),
                "cvss_v3_score": score,
                "cvss_v3_severity": sev,
                "cwe": cwes,
                "cisa_kev": kev_str,
                "epss_score": ep_score,
                "epss_percentile": ep_pct,
                "summary": clean_cell(summary, 500),
                "vendor_advisory_urls": " ; ".join(adv_urls[:4]),
                "fix_urls": " ; ".join(fix_urls[:4]),
                "other_references": " ; ".join(other_urls[:3]),
                "data_source": src,
            })
            for l in langs:
                lang_counts[l] += 1
            year_counts[pub[:4]] += 1

    rows.sort(key=lambda r: (r["published_date"], float(r["cvss_v3_score"] or 0)), reverse=True)

    fieldnames = [
        "cve_id", "aliases", "published_date", "last_modified", "vuln_status",
        "languages", "ecosystems", "packages", "affected_versions", "fixed_versions",
        "vulnerable_symbols", "cvss_v3_score", "cvss_v3_severity", "cwe",
        "cisa_kev", "epss_score", "epss_percentile", "summary",
        "vendor_advisory_urls", "fix_urls", "other_references", "data_source",
    ]
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        links = []
        w.writerows(strip_and_collect_rows(rows, links, source_name=os.path.basename(OUT_CSV)))
    links_csv = OUT_CSV[:-4] + "_links.csv"
    write_links_csv(links_csv, links)

    print(f"Wrote {len(rows)} rows to {OUT_CSV}")
    print("By language:", dict(lang_counts))
    print("By year:", dict(sorted(year_counts.items())))
    with_syms = sum(1 for r in rows if r["vulnerable_symbols"])
    with_kev = sum(1 for r in rows if r["cisa_kev"].startswith("Yes"))
    print(f"With vulnerable_symbols: {with_syms}, CISA KEV: {with_kev}")

if __name__ == "__main__":
    main()
