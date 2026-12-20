import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BATCH = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "next_pending_review_batch.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "next_pending_review_results.csv")


RESULTS = {
    "CVE-2025-6278": ("accepted_with_limits", "GitHub Advisory directly maps CVE-2025-6278 to Upsonic <0.56.0, os.path.join/markdown/server.py path traversal, fix 0.56.0, CWE-22, and public disclosure."),
    "CVE-2025-65719": ("accepted_with_limits", "GitHub Advisory directly maps CVE-2025-65719 to kubectl-mcp-server <1.2.0, crafted-page/code-execution impact and fix 1.2.0; source text has inconsistent UI wording and should remain limited."),
    "CVE-2025-65896": ("accepted_with_limits", "GitHub Advisory directly maps CVE-2025-65896 to asyncmy <=0.2.11 SQL injection via crafted dict keys and lists no patched version."),
    "CVE-2026-31237": ("accepted_with_limits", "GitHub Advisory directly maps CVE-2026-31237 to Ludwig <=0.10.4 predict/pickle deserialization RCE and lists no patched version."),
    "CVE-2026-31238": ("accepted_with_limits", "GitHub Advisory directly maps CVE-2026-31238 to Ludwig <=0.10.4 model-serving torch.load deserialization RCE and lists no patched version."),
    "CVE-2026-41283": ("accepted_with_limits", "GitHub Advisory and OSSA/Red Hat references directly map CVE-2026-41283 to Mistral exposed dangerous endpoints/RCE; fixed 20.1.1 and special 21.0.0/22.0.0 ranges require source reconciliation."),
    "CVE-2026-5971": ("accepted_with_limits", "GitHub Advisory directly maps CVE-2026-5971 to MetaGPT <=0.8.1 ActionNode.xml_fill eval injection and lists no patched version."),
}


def main():
    with open(BATCH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for field in ("primary_review_decision", "primary_review_basis", "canonical_change_recommended"):
        if field not in fields:
            fields.append(field)

    for row in rows:
        cid = row["cve_id"]
        if cid in RESULTS:
            decision, basis = RESULTS[cid]
            row["primary_review_decision"] = decision
            row["primary_review_basis"] = basis
            row["canonical_change_recommended"] = "no; limits/conflicts require separate field review"
        else:
            row["primary_review_decision"] = "source_review_pending"
            row["primary_review_basis"] = ""
            row["canonical_change_recommended"] = "no"

    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print("rows", len(rows), "source-backed", sum(r["primary_review_decision"] != "source_review_pending" for r in rows))


if __name__ == "__main__":
    main()
