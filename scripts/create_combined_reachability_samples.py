#!/usr/bin/env python3
"""Create 2 MB chunks from Java-only combined reachability field groups.

Examples:
  python3 scripts/create_combined_reachability_samples.py --files 1,2
  python3 scripts/create_combined_reachability_samples.py --files 1,2,3
  python3 scripts/create_combined_reachability_samples.py --files 1,2,3,4
"""

import argparse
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
OUTPUT_DIRS = {
    "1,2": OUTPUT_DIR,
    "1,2,3": ROOT / "data" / "combined_file1_file2_file3_2mb",
    "1,2,3,4": ROOT / "data" / "combined_file1_file2_file3_file4_2mb",
}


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
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--files",
        default="1,2",
        choices=("1,2", "1,2,3", "1,2,3,4"),
        help="reachability field groups to combine",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="override the default output directory",
    )
    args = parser.parse_args()

    if not SOURCE.exists():
        raise SystemExit(f"Source CSV not found: {SOURCE}")

    output_dir = args.output_dir.resolve() if args.output_dir else OUTPUT_DIRS[args.files]
    output_dir.mkdir(parents=True, exist_ok=True)
    for old_csv in output_dir.glob("*.csv"):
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
    if args.files in ("1,2,3", "1,2,3,4"):
        combined_fields += splitter.FILE3_SUPPORTING
    if args.files == "1,2,3,4":
        assigned = set(
            splitter.FILE1_HIGH
            + splitter.FILE2_SECONDARY
            + splitter.FILE3_SUPPORTING
            + splitter.FILE4_RESIDUAL
        )
        residual = [
            field for field in source_columns
            if field not in assigned and field not in removed and field != "cve_id"
        ]
        combined_fields += splitter.FILE4_RESIDUAL + residual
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
        prefixes = {
            "1,2": "combined_file1_file2_2mb",
            "1,2,3": "combined_file1_file2_file3_2mb",
            "1,2,3,4": "combined_file1_file2_file3_file4_2mb",
        }
        prefix = prefixes[args.files]
        path = output_dir / f"{prefix}_part{index:02d}.csv"
        content = csv_bytes(fieldnames, chunk)
        path.write_bytes(content)
        manifest.append(f"{path.name}=rows:{len(chunk)},bytes:{len(content)}")
        print(f"{path.name}: {len(chunk)} rows, {len(content)} bytes")

    (output_dir / "manifest.txt").write_text(
        "\n".join(manifest) + "\n", encoding="utf-8"
    )
    print(f"Created {len(chunks)} chunks")


if __name__ == "__main__":
    main()
