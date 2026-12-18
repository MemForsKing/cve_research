#!/usr/bin/env python3
"""Create 2 MB chunks from Java-only combined File 1 + File 2 fields."""

import csv
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import split_in_scope_reachability as splitter


SOURCE = ROOT / "cves_2022_2026_in_scope_reachability.csv"
OUTPUT_DIR = ROOT / "data" / "combined_file1_file2_2mb"
TARGET_SIZE = 2_000_000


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


def main():
    if not SOURCE.exists():
        raise SystemExit(f"Source CSV not found: {SOURCE}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for old_csv in OUTPUT_DIR.glob("*.csv"):
        old_csv.unlink()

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

    chunks = []
    current = []
    for row in java_rows:
        candidate = current + [row]
        if len(csv_bytes(fieldnames, candidate)) > TARGET_SIZE:
            if not current:
                raise RuntimeError("A single row exceeds the 2 MB target")
            chunks.append(current)
            current = [row]
        else:
            current = candidate
    if current:
        chunks.append(current)

    manifest = [
        f"source={SOURCE}",
        f"java_rows={len(java_rows)}",
        f"chunk_target_bytes={TARGET_SIZE}",
        f"fields={','.join(fieldnames)}",
        f"removed_duplicate_json_fields={','.join(sorted(removed))}",
    ]

    for index, chunk in enumerate(chunks, start=1):
        path = OUTPUT_DIR / f"combined_file1_file2_2mb_part{index:02d}.csv"
        content = csv_bytes(fieldnames, chunk)
        path.write_bytes(content)
        manifest.append(f"{path.name}=rows:{len(chunk)},bytes:{len(content)}")
        print(f"{path.name}: {len(chunk)} rows, {len(content)} bytes")

    (OUTPUT_DIR / "manifest.txt").write_text(
        "\n".join(manifest) + "\n", encoding="utf-8"
    )
    print(f"Created {len(chunks)} chunks")


if __name__ == "__main__":
    main()
