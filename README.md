# CVE Reachability Dataset (2022–2026)

Languages covered: **Java, C# (.NET / NuGet), JavaScript, Python, Go, COBOL** (plus cross-language protocol CVEs labeled `Multi`).

## Output Files

| File | Scope | Rows | Columns | Size |
| --- | --- | ---: | ---: | ---: |
| `cves_2022_2026_in_scope_reachability.csv` | **Primary unified dataset**: ALL Java CVEs (all severities) + ALL High & Critical CVEs for C#, JavaScript, Python, Go, COBOL (2022–2026) with full 44-column reachability schema | 14,546 | 44 | 55.4 MB |
| `cves_2022_2026_deep_reachability.csv` | Curated high-impact 2022–2026 CVEs researched individually against primary vendor advisories and fix commits | 239 | 43 | 0.91 MB |
| `cves_2022_2026_bulk.csv` | All non-rejected 2022–2026 CVEs (all severities) across Maven, npm, PyPI, Go, NuGet (OSV) + NVD CPEs | 21,719 | 22 | 19.6 MB |

## Data Sources

- **OSV.dev** bulk ecosystem exports (`Maven`, `npm`, `PyPI`, `Go`, `NuGet` — including GoVulnDB symbol-level imports where published)
- **NVD 2.0 JSON feeds** (`2022`–`2026`)
- **CISA KEV** (Known Exploited Vulnerabilities catalog)
- **FIRST EPSS** (Exploit Prediction Scoring System)
- **Primary vendor advisories & fix commits** (Spring, Apache, Microsoft MSRC, Node.js, Django, Python, Go, Atlassian, Progress, ConnectWise, Veeam, IBM CICS TX, OpenText/Micro Focus, etc.)

## Breakdown

### `cves_2022_2026_bulk.csv` (21,719 unique CVEs)
- **By language** (multi-language CVEs counted in each): Python (5,240), Java (5,219), JavaScript (5,164), Go (4,428), C# (1,840), COBOL (59)
- **By year**: 2022 (2,427), 2023 (2,586), 2024 (2,507), 2025 (2,985), 2026 (11,214)
- **With symbol metadata (`vulnerable_symbols`)**: 902 · **CISA KEV**: 138

### `cves_2022_2026_deep_reachability.csv` (239 unique CVEs)
- **By language**: Java (59), Python (49), JavaScript (40), Go (40), C# (39), COBOL (9), Multi (3)
- **By year**: 2022 (29), 2023 (41), 2024 (90), 2025 (57), 2026 (22)
- **CISA KEV**: 52 · **Confidence**: 231 High, 8 Medium · **Missing reachability fields**: 0

## Key Reachability Columns (`cves_2022_2026_deep_reachability.csv`)

- **Presence & Inventory**: `package_identifiers` (pURL/Maven/NuGet/CPE), `affected_versions`, `fixed_versions`, `vulnerable_files_classes_artifacts`, `presence_indicators`
- **Code & Attack Surface**: `vulnerable_functions_methods` (sinks & public wrappers), `entry_points_attack_surface`, `root_cause`
- **Preconditions**: `required_configuration`, `default_config_vulnerable`, `runtime_environment_preconditions`, `attacker_input_requirements`
- **Triage Decision Rules**: `reachable_conditions`, `not_reachable_conditions`, `inconclusive_conditions`, `vex_justification` (OpenVEX/CSAF)
- **Verification & Mitigation**: `static_detection_patterns`, `runtime_verification`, `mitigations_workarounds`, `vendor_advisory_url`, `fix_commit_url`

## Reproducibility

- `scripts/download.sh` — Downloads OSV, NVD 2.0, KEV, and EPSS raw feeds into `data/raw/`
- `scripts/extract_osv.py` — Extracts OSV zips and builds `data/cve_to_osv_index.json`
- `scripts/build_bulk_csv.py` — Generates `cves_2022_2026_bulk.csv`
- `scripts/build_deep_csv.py` — Assembles and validates `cves_2022_2026_deep_reachability.csv` from `data/deep/batch_*.json`
