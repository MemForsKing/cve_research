import json
import os
import subprocess
import time
import gzip
import hashlib
from urllib.parse import urlparse


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = os.environ.get(
    "CVE_SOURCE_TARGETS",
    os.path.join(ROOT, "data", "per_cve_review", "source_candidates_roundrobin.csv"),
)
OUT_DIR = os.path.join(ROOT, "data", "per_cve_review", "fetch_cache")
DELAY_SECONDS = 0.15
MAX_TIME_SECONDS = 20


def extract_status(raw):
    code = raw[-3:] if len(raw) >= 3 else ""
    body = raw[:-3] if code.isdigit() else raw
    return code, body


def already_done(out, key):
    if not os.path.exists(out):
        return False
    with open(out, encoding="utf-8") as f:
        for line in f:
            try:
                record = json.loads(line)
                if record.get("key") == key and record.get("text_path"):
                    return True
            except json.JSONDecodeError:
                pass
    return False


def main(limit=0):
    os.makedirs(OUT_DIR, exist_ok=True)
    text_dir = os.path.join(OUT_DIR, "text")
    os.makedirs(text_dir, exist_ok=True)
    cache = os.path.join(OUT_DIR, "fetch_results.jsonl")
    seen_keys = set()
    consecutive_blocked = 0
    processed = 0

    import csv
    with open(TARGETS, newline="", encoding="utf-8-sig") as f:
        targets = list(csv.DictReader(f))

    with open(cache, "a", encoding="utf-8") as out:
        for target in targets:
            cid = target["cve_id"]
            url = target["source_url"]
            key = cid + "\t" + url
            if key in seen_keys or already_done(cache, key):
                continue
            seen_keys.add(key)

            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                continue

            proc = subprocess.run(
                ["curl", "-L", "--max-time", str(MAX_TIME_SECONDS), "-s",
                 "-w", "%{http_code}", url],
                capture_output=True,
            )
            raw = proc.stdout.decode("utf-8", "replace")
            code, body = extract_status(raw)

            if code in ("403", "429", "503"):
                consecutive_blocked += 1
            else:
                consecutive_blocked = 0

            text = body[:100000]
            sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
            text_path = os.path.join(text_dir, sha + ".gz")
            if not os.path.exists(text_path):
                with gzip.open(text_path, "wt", encoding="utf-8") as f:
                    f.write(text)
            record = {
                "key": key,
                "cve_id": cid,
                "url": url,
                "status": code,
                "text_sha256": sha,
                "text_path": text_path,
                "text_chars": len(text),
                "cve_explicitly_mentioned": cid.lower() in text.lower(),
                "retrieval_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            out.write(json.dumps(record) + "\n")
            out.flush()
            processed += 1
            if limit and processed >= limit:
                break
            if consecutive_blocked >= 10:
                print("COOLDOWN: 10 blocked/rate-limit responses; waiting 60 seconds")
                time.sleep(60)
                consecutive_blocked = 0
            time.sleep(DELAY_SECONDS)

    print("processed", processed)


if __name__ == "__main__":
    import sys
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    main(limit)
