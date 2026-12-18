"""Strip URLs from CSV cells and export them to a separate sidecar CSV."""
import csv
import re

# Feature switches: keep the URL defanging/splitting implementation available,
# but disable both behaviors without removing their call paths.
DEFANG_URLS_ENABLED = False
SPLIT_URLS_ENABLED = False

# Matches http(s)://..., hxxp(s)[:]//..., ftp://..., fxp[:]//..., or www./www[.]...
_URL_RE = re.compile(
    r"(?i)\b(?:(?:https?|hxxps?|ftp|fxp)(?:\[:\]|:)//[^\s,;\"'<>)\]]+|(?:www(?:\[\.\]|\.)[^\s,;\"'<>)\]]+))"
)

_URL_COLUMNS = {
    "vendor_advisory_url",
    "vendor_advisory_urls",
    "fix_commit_url",
    "fix_urls",
    "other_references",
}


def _refang(url):
    """Normalize defanged URL back to standard form for the sidecar file."""
    u = re.sub(r"(?i)^hxxps\[:\]//", "https://", url)
    u = re.sub(r"(?i)^hxxp\[:\]//", "http://", u)
    u = re.sub(r"(?i)^fxp\[:\]//", "ftp://", u)
    u = re.sub(r"(?i)^www\[\.\]", "www.", u)
    return u


def strip_urls(val, is_url_col=False):
    """Return (cleaned_str, extracted_urls) with all URLs removed from val."""
    if not DEFANG_URLS_ENABLED:
        return val, []
    if not isinstance(val, str) or not val:
        return val, []
    found = [_refang(m.group(0)) for m in _URL_RE.finditer(val)]
    if not found:
        return val, []
    if is_url_col:
        return "", found
    cleaned = _URL_RE.sub("[link removed]", val)
    return cleaned, found


def strip_and_collect_rows(rows, links_out, source_name=""):
    """Yield cleaned row dicts while appending (cve_id, source, column, url) to links_out."""
    for r in rows:
        if not DEFANG_URLS_ENABLED:
            yield r
            continue
        cve_id = r.get("cve_id", "")
        cleaned_row = {}
        for k, v in r.items():
            cleaned_v, urls = strip_urls(v, is_url_col=(k in _URL_COLUMNS))
            cleaned_row[k] = cleaned_v
            for u in urls:
                links_out.append((cve_id, source_name, k, u))
        yield cleaned_row


def write_links_csv(path, links):
    """Write extracted links to a sidecar CSV file."""
    if not SPLIT_URLS_ENABLED:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cve_id", "source", "column", "url"])
        w.writerows(links)
