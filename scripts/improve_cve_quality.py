import glob
import json
import os
import re


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENRICHED = os.path.join(ROOT, "data", "deep_enriched")
RETRIEVAL_DATE = "2026-12-19"

PROVENANCE_FIELDS = ("source_type", "source_urls", "retrieval_date", "field_confidence")


def clean(value, limit=1200):
    value = re.sub(r"\s+", " ", str(value or "")).strip()
    return value[:limit]


def is_reconstructed(batch_id):
    match = re.match(r"stage1_(\d+)$", batch_id or "")
    if match and int(match.group(1)) >= 188:
        return True
    return (batch_id or "").startswith(("stage2_", "stage3_"))


def infer_source_type(record, batch):
    notes = record.get("research_notes", "")
    if "Live GitHub Advisory page" in notes:
        if "Additional primary/specialist source" in notes:
            return "GitHub Advisory + specialist/vendor primary source + local OSV/NVD"
        return "GitHub Advisory + local OSV/NVD"
    if "Additional primary/specialist source" in notes:
        return "Specialist/vendor primary source + local OSV/NVD"
    if batch.get("web_verified"):
        return "Primary-source/web reviewed"
    if is_reconstructed(batch.get("batch_id", "")):
        return "Local OSV/NVD/advisory synthesized"
    return "Advisory synthesized"


def source_urls(record):
    urls = []
    for field in ("vendor_advisory_url", "fix_commit_url", "other_references"):
        value = clean(record.get(field, ""), 2000)
        if not value or value.lower() in ("unknown", "n/a", "none"):
            continue
        for url in re.findall(r"https://[^\s;,]+", value):
            url = url.rstrip(".,)")
            if url not in urls:
                urls.append(url)
    return " ; ".join(urls)


def normalize_reconstructed(record, batch):
    if not is_reconstructed(batch.get("batch_id", "")):
        return
    notes = record.get("research_notes", "")
    component = clean(record.get("component") or record.get("package_identifiers") or "the affected component", 180)
    fixed = clean(record.get("fixed_versions"), 300)
    affected = clean(record.get("affected_versions"), 300)
    entry_points = clean(record.get("entry_points_attack_surface"), 300)
    record["reachable_conditions"] = clean(
        f"Reachable when {component} in affected range {affected or '(see affected_versions)'} "
        f"is deployed and attacker-controlled or service-triggered input reaches the vulnerable "
        f"code path{'; exposure: ' + entry_points if entry_points else ''}.",
        700,
    )
    if "Live GitHub Advisory page" in notes or "Additional primary/specialist source" in notes:
        record["not_reachable_conditions"] = (
            f"Not reachable if {component} is upgraded/patched to {fixed}, the component is absent, "
            "or the affected code path/exposure is not deployed."
        ) if fixed and fixed.lower() not in ("unknown", "unknown/no fixed version listed", "n/a") else (
            f"Not reachable if {component} is absent or unexposed, or the affected code path "
            "and attacker-controlled input are unavailable."
        )
        record["inconclusive_conditions"] = clean(
            f"Confirm source symbols/files, deployment exposure, data flow, and runtime exploitability "
            f"for {component}.",
            500,
        )
        mitigation = record.get("mitigations_workarounds", "")
        if "Upgrade to the listed fixed version" in mitigation or "apply vendor mitigation/workaround" in mitigation.lower():
            if fixed and fixed.lower() not in ("unknown", "unknown/no fixed version listed", "n/a"):
                record["mitigations_workarounds"] = clean(
                    f"Upgrade {component} to {fixed}; if immediate upgrade is unavailable, apply the "
                    "cited advisory/vendor guidance and restrict affected exposure.",
                    600,
                )
            else:
                record["mitigations_workarounds"] = clean(
                    f"Apply the cited advisory/vendor guidance for {component}; until patched, restrict "
                    "affected exposure and untrusted input.",
                    600,
                )
        return

    if fixed and fixed.lower() not in ("unknown", "unknown/no fixed version listed", "n/a"):
        record["not_reachable_conditions"] = (
            f"Not reachable if {component} is upgraded/patched to {fixed}, the component is absent, "
            "or the affected code path/exposure is not deployed."
        )
        record["mitigations_workarounds"] = clean(
            f"Upgrade {component} to {fixed}; if immediate upgrade is unavailable, apply vendor guidance "
            "and restrict the affected feature or untrusted input.",
            600,
        )
    else:
        record["not_reachable_conditions"] = (
            f"Not reachable if {component} is absent or unexposed, or the affected code path "
            "and attacker-controlled input are unavailable."
        )
        record["mitigations_workarounds"] = clean(
            f"Apply vendor guidance or patch availability; until patched, restrict {component} "
            "exposure and untrusted input.",
            600,
        )
    record["inconclusive_conditions"] = clean(
        f"Confirm source symbols/files, deployment exposure, data flow, and runtime exploitability "
        f"for {component}.",
        500,
    )


def normalize_verbosity(record):
    for field in ("technical_description", "root_cause"):
        record[field] = clean(record.get(field), 1200)
    for field in ("reachable_conditions", "not_reachable_conditions", "inconclusive_conditions"):
        record[field] = clean(record.get(field), 700)
    for field in ("mitigations_workarounds", "static_detection_patterns", "runtime_verification"):
        record[field] = clean(record.get(field), 600)


def main():
    changed = 0
    for p in sorted(glob.glob(os.path.join(ENRICHED, "stage*.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                batch = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        batch_changed = False
        for record in batch.get("records", []):
            normalize_reconstructed(record, batch)
            normalize_verbosity(record)

            source_type = infer_source_type(record, batch)
            record["source_type"] = source_type
            record["source_urls"] = clean(source_urls(record), 1200)
            record["retrieval_date"] = RETRIEVAL_DATE if "Live GitHub Advisory" in record.get("research_notes", "") or "Additional primary/specialist" in record.get("research_notes", "") else ""
            record["field_confidence"] = clean(record.get("research_confidence"), 30) or "Low"
            batch_changed = True

        if batch_changed:
            with open(p, "w", encoding="utf-8") as f:
                json.dump(batch, f, indent=2)
                f.write("\n")
            changed += 1
    print(f"Updated {changed} enrichment batches")


if __name__ == "__main__":
    main()
