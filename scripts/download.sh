#!/bin/zsh
# Downloads raw public vulnerability data into ./data/raw
set -e
cd "$(dirname "$0")/.."
mkdir -p data/raw/osv data/raw/nvd
for eco in Maven npm PyPI Go OSS-Fuzz; do
  curl -fsSL --retry 3 -o "data/raw/osv/${eco}.zip" "https://osv-vulnerabilities.storage.googleapis.com/${eco}/all.zip" && echo "OK osv $eco"
done
curl -fsSL --retry 3 -o data/raw/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json && echo "OK kev"
curl -fsSL --retry 3 -o data/raw/epss.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz && echo "OK epss" || \
curl -fsSL --retry 3 -o data/raw/epss.csv.gz https://epss.cyentia.com/epss_scores-current.csv.gz && echo "OK epss(alt)"
for y in 2022 2023 2024 2025 2026; do
  curl -fsSL --retry 3 -o "data/raw/nvd/nvdcve-2.0-${y}.json.gz" "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-${y}.json.gz" && echo "OK nvd $y"
done
ls -la data/raw data/raw/osv data/raw/nvd
