import csv
import glob
import json
import os
import re


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QUEUE_DIR = os.path.join(ROOT, "data", "enrich_queue")
OUT_DIR = os.path.join(ROOT, "data", "deep_enriched")
OSV_INDEX = json.load(open(os.path.join(ROOT, "data", "cve_to_osv_index.json"), encoding="utf-8"))
OSV_CACHE = {}


def full_osv_advisory(cve_id):
    if cve_id in OSV_CACHE:
        return OSV_CACHE[cve_id]
    parts = []
    for relative in OSV_INDEX.get(cve_id, [])[:4]:
        path = os.path.join(ROOT, relative)
        try:
            with open(path, encoding="utf-8") as f:
                advisory = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        text = clean(advisory.get("summary")) + "\n" + clean(advisory.get("details"))
        if text.strip():
            parts.append(text.strip())
        for ref in advisory.get("references", []):
            url = clean(ref.get("url"))
            if url:
                parts.append(url)
    result = "\n".join(dict.fromkeys(parts))[:12000]
    OSV_CACHE[cve_id] = result
    return result


def clean(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def primary_url(text):
    urls = re.findall(r"https://[^)\s]+", text or "")
    for url in urls:
        url = url.rstrip(".,]")
        if "github.com/advisories/" in url:
            return url
    return urls[0].rstrip(".,]") if urls else ""


def commit_url(text):
    urls = re.findall(r"https://github\.com/[^\s)]+/commit/[0-9a-fA-F]+", text or "")
    return urls[0].rstrip(".,]") if urls else "Unknown"


def title(item):
    desc = clean(item.get("nvd_description"))
    if desc:
        sentence = re.split(r"[.!?]", desc, maxsplit=1)[0]
        return sentence[:160] or item["cve_id"]
    return item["cve_id"]


def ecosystem_category(ecosystems):
    ecosystems = ecosystems.lower()
    if "maven" in ecosystems:
        return "Library/Framework"
    if "npm" in ecosystems:
        return "Library/Framework"
    if "pypi" in ecosystems:
        return "Library/Framework"
    if "go" in ecosystems:
        return "Library/Framework"
    if ecosystems:
        return "Library/Framework"
    return "Unknown"


def extract_section(text, headings):
    for heading in headings:
        match = re.search(
            rf"(?is)^#{{0,3}}\s*{heading}\s*$\n(.+?)(?=^#{{0,3}}\s*\S|\Z)",
            text,
            re.MULTILINE,
        )
        if match:
            return clean(match.group(1))[:1200]
    return ""


def source_artifacts(text):
    artifacts = []
    for match in re.findall(r"https://github\.com/[^\s)]+/blob/[^\s)]+", text or ""):
        artifacts.append(match.rstrip(".,]"))
    for match in re.findall(r"`([^`\n]+\.(?:go|py|js|ts|tsx|jsx|java|cs|php|c|cc|cpp|rs|vue))(?::[^`]*)?`", text or "", re.I):
        artifacts.append(match)
    return "; ".join(dict.fromkeys(artifacts))[:1200]


def best_advisory_url(item, advisory):
    explicit = clean(item.get("vendor_advisory_urls"))
    if explicit:
        return explicit
    ghsa = re.findall(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", item.get("aliases", ""), re.I)
    if ghsa:
        return "https://github.com/advisories/" + ghsa[0].upper()
    return primary_url(advisory)


def record(item):
    cid = item["cve_id"]
    full_advisory = full_osv_advisory(cid)
    advisory = clean(full_advisory or item.get("osv_advisory_details") or item.get("nvd_description"))
    desc = clean(item.get("nvd_description"))
    fixed = clean(item.get("fixed_versions")) or "Unknown/no fixed version listed"
    affected = clean(item.get("affected_versions"))
    symbols = clean(item.get("vulnerable_symbols"))
    packages = clean(item.get("packages"))
    ecosystems = clean(item.get("ecosystems"))
    languages = [x.strip() for x in item.get("languages", "").split(";") if x.strip()]
    cwe = clean(item.get("cwe")) or "Unknown"
    vendor_url = best_advisory_url(item, advisory)
    fix_url = clean(item.get("fix_urls")) or commit_url(advisory)

    if advisory:
        technical = advisory[:2400]
    else:
        technical = desc
    section_mitigations = extract_section(advisory, ("Mitigations?", "Workarounds?", "Patches?"))
    artifacts = source_artifacts(advisory)
    lower_advisory = advisory.lower()
    public_exploit = "Yes" if re.search(r"\b(proof of concept|poc|public exploit|weaponized exploit)\b", lower_advisory) else "Unknown"
    evidence_score = (
        bool(symbols) + bool(fix_url and fix_url != "Unknown") +
        bool(vendor_url) + bool(artifacts) + (len(advisory) >= 700)
    )
    confidence = "Medium" if evidence_score >= 3 else "Low"
    if evidence_score >= 5 and symbols and artifacts:
        confidence = "Medium"
    root_cause = clean(desc)
    if root_cause:
        root_cause = "Queued NVD/advisory evidence indicates: " + root_cause[:1000]
    else:
        root_cause = f"Implementation-level root cause requires primary source review ({cwe})."

    reachable = (
        f"Affected version/component is deployed and attacker-controlled or service-triggered "
        f"input reaches the vulnerable {packages or 'component'} code path."
    )
    not_reachable = (
        f"Patched/unaffected version or component not deployed; "
        f"affected code path, required configuration, or attacker input is absent."
    )
    inconclusive = (
        "Source-level symbols, exact request/dataflow, deployment exposure, and runtime "
        "exploitability require review of primary source/advisory/patch evidence."
    )

    return {
        "affected_versions": affected,
        "aliases": clean(item.get("aliases")),
        "attacker_input_requirements": "Deployment/application-specific attacker-controlled input or service trigger; verify against advisory/source.",
        "cisa_kev": clean(item.get("cisa_kev")),
        "component": packages or "Unknown",
        "cve_id": cid,
        "cvss_v3_score": clean(item.get("cvss_v3_score")),
        "cvss_v3_vector": clean(item.get("cvss_v3_vector")),
        "cvss_v4": clean(item.get("cvss_v4")),
        "cwe": cwe,
        "default_config_vulnerable": "Unknown - verify affected feature is enabled and deployed.",
        "ecosystem": ecosystems,
        "entry_points_attack_surface": "Network/application/service entry points identified by advisory/source review.",
        "fix_commit_url": fix_url,
        "fixed_versions": fixed,
        "inconclusive_conditions": inconclusive,
        "language": languages[0] if languages else "Unknown",
        "mitigations_workarounds": section_mitigations or "Upgrade to the listed fixed version or vendor-patched release; apply vendor mitigation/workaround if documented.",
        "not_reachable_conditions": not_reachable,
        "other_references": clean(item.get("other_references")),
        "package_identifiers": packages,
        "presence_indicators": f"Affected {packages or 'package/component'} version and deployment of the advisory-described vulnerable code path.",
        "public_exploit": public_exploit,
        "published_date": clean(item.get("published_date")),
        "reachable_conditions": reachable,
        "required_configuration": "Affected version and advisory-described feature/exposure.",
        "research_confidence": confidence,
        "research_notes": "Locally synthesized from queued NVD/OSV advisory text; not primary-source web verified. Evidence score " + str(evidence_score) + "/5.",
        "root_cause": root_cause,
        "runtime_environment_preconditions": "Deployment-specific network reachability, feature configuration, privileges, and runtime environment.",
        "runtime_verification": "Review patched and affected source; run an isolated, harmless version/configuration test against affected behavior.",
        "software_category": ecosystem_category(ecosystems),
        "static_detection_patterns": f"Identify {packages or 'affected package'} in the listed affected range and review the advisory-described vulnerable code path.",
        "technical_description": technical or desc,
        "title": title(item),
        "vendor_advisory_url": vendor_url,
        "vendor_maintainer": "Unknown",
        "vex_justification": "Deployment, configuration, and dataflow preconditions require validation; use not_affected only after proving absence of the vulnerable component/code path/exposure.",
        "vulnerability_class": cwe,
        "vulnerable_files_classes_artifacts": artifacts or "Source files/classes/artifacts require primary-source review.",
        "vulnerable_functions_methods": symbols or "Symbols not provided; requires source/advisory review.",
    }


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    counts = []
    for queue_index in range(1, 35):
        queue_path = os.path.join(QUEUE_DIR, f"stage1_{queue_index:04d}.json")
        with open(queue_path, encoding="utf-8") as f:
            queue = json.load(f)
        output_name = f"stage1_{188 + queue_index:04d}.json"
        output_path = os.path.join(OUT_DIR, output_name)
        output = {
            "batch_id": f"stage1_{188 + queue_index:04d}",
            "stage": "stage1",
            "web_verified": False,
            "records": [record(item) for item in queue["items"]],
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2)
            f.write("\n")
        counts.append((output_name, len(output["records"])))
    print("Wrote", sum(n for _, n in counts), "records")
    for name, n in counts:
        print(name, n)


def process_remaining_stages():
    os.makedirs(OUT_DIR, exist_ok=True)
    totals = {}
    for stage in ("stage2", "stage3"):
        stage_total = 0
        stage_output_count = 0
        index = 0
        while True:
            queue_path = os.path.join(QUEUE_DIR, f"{stage}_{index:04d}.json")
            if not os.path.exists(queue_path):
                break
            with open(queue_path, encoding="utf-8") as f:
                queue = json.load(f)
            output_path = os.path.join(OUT_DIR, f"{stage}_{index:04d}.json")
            output = {
                "batch_id": f"{stage}_{index:04d}",
                "stage": stage,
                "web_verified": False,
                "records": [record(item) for item in queue["items"]],
            }
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(output, f, indent=2)
                f.write("\n")
            stage_total += len(output["records"])
            stage_output_count += 1
            index += 1
        totals[stage] = (stage_output_count, stage_total)
    print("Wrote remaining stages:", totals)


if __name__ == "__main__":
    main()
    process_remaining_stages()
