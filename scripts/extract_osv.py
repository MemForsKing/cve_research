"""Extract OSV zips and build an index CVE -> list of OSV json file paths."""
import json, os, zipfile, collections
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw", "osv")
OUT = os.path.join(ROOT, "data", "osv")
idx = collections.defaultdict(list)
for z in sorted(os.listdir(RAW)):
    eco = z[:-4]
    d = os.path.join(OUT, eco)
    os.makedirs(d, exist_ok=True)
    with zipfile.ZipFile(os.path.join(RAW, z)) as zf:
        for name in zf.namelist():
            if name.startswith("MAL-"):
                continue  # malicious-package reports, not CVEs
            data = zf.read(name)
            try:
                j = json.loads(data)
            except Exception:
                continue
            ids = [j.get("id", "")] + j.get("aliases", []) + j.get("upstream", [])
            cves = {i for i in ids if i.startswith("CVE-")}
            if not cves:
                continue
            p = os.path.join(d, name)
            with open(p, "wb") as f:
                f.write(data)
            for c in cves:
                idx[c].append(os.path.relpath(p, ROOT))
with open(os.path.join(ROOT, "data", "cve_to_osv_index.json"), "w") as f:
    json.dump(idx, f, indent=0, sort_keys=True)
print("CVEs indexed:", len(idx))
