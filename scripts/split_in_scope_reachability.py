#!/usr/bin/env python3
"""Create GitHub-viewable Java-only CSV splits."""

import argparse
import csv
import io
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = ROOT / "cves_2022_2026_in_scope_reachability.csv"
DEFAULT_OUTPUT_DIR = ROOT / "data" / "split_in_scope_reachability"
GITHUB_CSV_LIMIT = 512 * 1024
MAX_BYTES = 5 * 1024 * 1024

FILE1_HIGH = [
    "reachability_tier", "root_cause", "vulnerable_functions_methods",
    "entry_points_attack_surface", "vulnerable_files_classes_artifacts",
    "presence_indicators", "attacker_input_requirements", "reachable_conditions",
    "not_reachable_conditions", "inconclusive_conditions",
    "static_detection_patterns", "runtime_verification",
]
FILE2_SECONDARY = [
    "package_identifiers", "affected_versions", "fixed_versions",
    "required_configuration", "default_config_vulnerable",
    "runtime_environment_preconditions", "mitigations_workarounds",
]
FILE3_SUPPORTING = [
    "aliases", "title", "language", "software_category", "ecosystem",
    "vendor_maintainer", "component", "published_date", "cvss_v3_score",
    "cvss_v3_vector", "cvss_v4", "cwe", "cisa_kev", "epss_score",
    "epss_percentile", "public_exploit", "vulnerability_class",
    "technical_description", "vex_justification", "vendor_advisory_url",
    "fix_commit_url", "other_references",
]
FILE4_RESIDUAL = ["research_confidence", "research_notes"]

JSON_KEY_ALIASES = {
    "aliases": {"aliases"},
    "title": {"title"},
    "vendor_maintainer": {"vendor", "vendorname", "publisher"},
    "component": {"product", "component", "package", "name"},
    "package_identifiers": {"cpes", "purl", "packageidentifiers", "package_name"},
    "affected_versions": {"affected", "affecteddata", "versions", "status"},
    "fixed_versions": {"fixed", "fixedversion", "fixedversions"},
    "published_date": {"published", "publisheddate"},
    "cvss_v3_score": {"basescore", "cvssmetricv31", "cvssmetricv30"},
    "cvss_v3_vector": {"vectorstring", "cvssmetricv31", "cvssmetricv30"},
    "cvss_v4": {"cvssmetricv40", "basescore", "vectorstring"},
    "cwe": {"weaknesses", "problemtype", "cwe"},
    "cisa_kev": {"cveid", "knownransomwarecampaignuse", "dateadded", "vendorproject"},
    "epss_score": {"epss", "epssscore"},
    "epss_percentile": {"epsspercentile", "percentile"},
    "technical_description": {"descriptions", "description", "summary", "details"},
    "vendor_advisory_url": {"references", "url", "advisory"},
    "fix_commit_url": {"references", "url", "commit"},
    "other_references": {"references", "url"},
}


def normalize(value):
    return re.sub(r"[^a-z0-9]", "", value.lower())


NVD_JSON_KEYS = {
    normalize(key)
    for key in (
        "affected", "affectedData", "baseScore", "cpeMatch", "cpes", "cve",
        "descriptions", "metrics", "problemTypes", "published", "references",
        "sourceIdentifier", "vectorString", "vendor", "versions", "weaknesses",
    )
}


def is_java_language(language):
    tokens = re.split(r"[;,()]", language or "")
    return "java" in {token.strip().lower() for token in tokens}


def csv_bytes(fieldnames, rows):
    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue().encode("utf-8")


def write_csv_parts(output_dir, base_name, fieldnames, rows, limit):
    chunks = []
    current = []
    for row in rows:
        candidate = current + [row]
        if len(csv_bytes(fieldnames, candidate)) > limit:
            if not current:
                raise RuntimeError(f"A single row in {base_name} exceeds {limit} bytes")
            chunks.append(current)
            current = [row]
        else:
            current = candidate
    if current:
        chunks.append(current)

    paths = []
    for index, chunk in enumerate(chunks, start=1):
        path = (
            output_dir / f"{base_name}_part{index:02d}.csv"
            if len(chunks) > 1
            else output_dir / f"{base_name}.csv"
        )
        content = csv_bytes(fieldnames, chunk)
        path.write_bytes(content)
        if len(content) > limit:
            raise RuntimeError(f"{path.name} exceeds {limit} bytes")
        paths.append(path)
    return paths


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument(
        "--include-java-copy",
        action="store_true",
        help="also create row-partitioned copies of the Java-only source",
    )
    args = parser.parse_args()

    source = args.source.resolve()
    if not source.exists():
        raise SystemExit(f"Source CSV not found: {source}")

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    for old_csv in output_dir.glob("*.csv"):
        old_csv.unlink()

    with source.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        source_columns = reader.fieldnames or []
        java_rows = [row for row in reader if is_java_language(row.get("language", ""))]

    duplicate_fields = set()
    for column in source_columns:
        aliases = JSON_KEY_ALIASES.get(column)
        if aliases and {normalize(alias) for alias in aliases} & NVD_JSON_KEYS:
            duplicate_fields.add(column)
    duplicate_fields.discard("cve_id")

    categories = [
        ("file_1_high_priority", FILE1_HIGH),
        ("file_2_reachability_secondary", FILE2_SECONDARY),
        ("file_3_supporting", FILE3_SUPPORTING),
        ("file_4_residual", FILE4_RESIDUAL),
    ]
    assigned = {field for _, fields in categories for field in fields}
    residual = [
        field for field in source_columns
        if field not in assigned and field not in duplicate_fields and field != "cve_id"
    ]
    categories[3] = (categories[3][0], categories[3][1] + residual)

    manifest = [
        f"source={source}",
        f"java_rows={len(java_rows)}",
        f"github_csv_limit={GITHUB_CSV_LIMIT}",
        f"removed_duplicate_json_fields={','.join(sorted(duplicate_fields))}",
    ]

    copy_paths = []
    if args.include_java_copy:
        copy_paths = write_csv_parts(
            output_dir,
            "cves_2022_2026_in_scope_reachability_java_copy",
            source_columns,
            java_rows,
            GITHUB_CSV_LIMIT,
        )

    all_paths = list(copy_paths)
    for name, fields in categories:
        fields = [
            field for field in fields
            if field in source_columns and field not in duplicate_fields
        ]
        fieldnames = ["cve_id"] + [field for field in fields if field != "cve_id"]
        paths = write_csv_parts(
            output_dir, name, fieldnames, java_rows, GITHUB_CSV_LIMIT
        )
        all_paths.extend(paths)
        manifest.append(f"{name}=cve_id,{','.join(fieldnames[1:])}")

    for path in all_paths:
        if path.stat().st_size > GITHUB_CSV_LIMIT:
            raise RuntimeError(f"{path.name} exceeds GitHub CSV limit")
        if path.stat().st_size > MAX_BYTES:
            raise RuntimeError(f"{path.name} exceeds 5 MiB limit")

    manifest.append("copy=" + ",".join(path.name for path in copy_paths))
    (output_dir / "manifest.txt").write_text("\n".join(manifest) + "\n", encoding="utf-8")

    print(f"Java-related rows: {len(java_rows)}")
    print(f"GitHub CSV limit: {GITHUB_CSV_LIMIT} bytes")
    print(f"Created {len(all_paths)} GitHub-viewable category/copy files")
    for path in sorted(all_paths):
        print(f"{path.name}: {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
