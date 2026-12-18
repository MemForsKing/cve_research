#!/usr/bin/env python3
"""Create sample-only combined File 1 + File 2 CSVs (Java CVEs)."""

import csv
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import split_in_scope_reachability as splitter


SOURCE = ROOT / "cves_2022_2026_in_scope_reachability.csv"
OUTPUT_DIR = ROOT / "data" / "split_in_scope_reachability" / "samples"
SAMPLE_COUNT = 3
TARGET_SIZES = (1_000_000, 2_000_000)


def csv_bytes(fieldnames, rows):
    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue().encode("utf-8")


def duplicate_fields(source_columns):
    removed = set()
    for column in source_columns:
        aliases = splitter.JSON_KEY_ALIASES.get(column)
        if aliases and {splitter.normalize(alias) for alias in aliases} & splitter.NVD_JSON_KEYS:
            removed.add(column)
    removed.discard("cve_id")
    return removed


def next_chunk(rows, fieldnames, target_size):
    chunk = []
    for index, row in enumerate(rows):
        candidate = chunk + [row]
        if len(csv_bytes(fieldnames, candidate)) > target_size:
            if not chunk:
                chunk = [row]
                index += 1
            return chunk, rows[index:]
        chunk = candidate
    return chunk, []


def main():
    if not SOURCE.exists():
        raise SystemExit(f"Source CSV not found: {SOURCE}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    with SOURCE.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        source_columns = reader.fieldnames or []
        java_rows = [
            row for row in reader
            if splitter.is_java_language(row.get("language", ""))
        ]

    removed = duplicate_fields(source_columns)
    combined_fields = splitter.FILE1_HIGH + splitter.FILE2_SECONDARY
    combined_fields = [
        field for field in combined_fields
        if field in source_columns and field not in removed
    ]
    fieldnames = ["cve_id"] + [
        field for field in combined_fields if field != "cve_id"
    ]

    manifest = [
        f"source={SOURCE}",
        f"java_rows={len(java_rows)}",
        f"fields={','.join(fieldnames)}",
        f"removed_duplicate_json_fields={','.join(sorted(removed))}",
    ]

    for target_size in TARGET_SIZES:
        remaining = java_rows
        label = f"{target_size // 1_000_000}mb"
        for sample_number in range(1, SAMPLE_COUNT + 1):
            if not remaining:
                break
            chunk, remaining = next_chunk(remaining, fieldnames, target_size)
            path = OUTPUT_DIR / f"combined_file1_file2_{label}_sample{sample_number:02d}.csv"
            content = csv_bytes(fieldnames, chunk)
            path.write_bytes(content)
            manifest.append(
                f"{path.name}=rows:{len(chunk)},bytes:{len(content)}"
            )
            print(f"{path.name}: {len(chunk)} rows, {len(content)} bytes")

    (OUTPUT_DIR / "manifest.txt").write_text(
        "\n".join(manifest) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
