import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "human_review_pack.csv")
OUT = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "top20_pilot_review.csv")


DECISIONS = {
    "CVE-2023-43177": ("conflict_manual_review", "Primary/fix-range evidence is inconsistent in the existing record (references both prior to 10.5.1 and fixed 10.5.2); require authoritative CrushFTP/NVD reconciliation."),
    "CVE-2022-42122": ("conflict_manual_review", "Liferay primary page directly supports Portal 7.3.7 and 7.4.0, but the CSV adds DXP/module ranges not established by this page."),
    "CVE-2023-1782": ("accepted_with_limits", "HashiCorp/GHSA directly supports Nomad 1.5.0-1.5.2, fixed 1.5.3 and unauthenticated ACL bypass under no-mTLS configuration."),
    "CVE-2024-23590": ("accepted_with_limits", "Apache OSS-mail source/claim candidate directly names CVE-2024-23590, Apache Kylin session fixation and affected/fixed range; exact downstream runtime preconditions remain limited."),
    "CVE-2024-25170": ("accepted_with_limits", "GitHub Advisory directly supports Mezzanine <=6.0.0, Host-header access-control bypass and no patched version."),
    "CVE-2024-35056": ("accepted_with_limits", "GitHub Advisory directly supports ait-core <=2.5.2 SQL injection in query_packets/insert and no patched version."),
    "CVE-2024-36265": ("accepted_with_limits", "Apache OSS-mail source/claim candidate directly names CVE-2024-36265 and affected Apache Submarine Server Core authorization bypass; fix status/source is limited."),
    "CVE-2024-36536": ("accepted_with_limits", "GitHub Advisory directly supports fabedge <=0.8.1 insecure permissions/token exposure and no patched version."),
    "CVE-2024-41259": ("accepted_with_limits", "GitHub Advisory directly supports Navidrome <=0.52.3 MD5/Gravatar account manipulation and no patched version."),
    "CVE-2024-45479": ("accepted_with_limits", "Apache OSS/source candidates directly support Ranger UI SSRF prior to 2.5.0 and fixed 2.5.0; downstream exact source symbols remain limited."),
    "CVE-2024-46957": ("accepted_with_limits", "Primary Mellium/GitHub sources support mellium.im/xmpp affected through 0.21.4 and 0.22.0 fix; exact implementation claims require source/diff review."),
    "CVE-2024-53351": ("accepted_with_limits", "GitHub Advisory directly supports PipeCD <=0.49.0 insecure permissions/service-account token escalation and no patched version."),
    "CVE-2024-55532": ("accepted_with_limits", "Apache OSS/source candidates directly support Ranger CSV formula-neutralization issue before 2.6.0 and fixed 2.6.0."),
    "CVE-2024-56180": ("accepted_with_limits", "Apache OSS/source candidates directly support EventMesh raft Hessian deserialization RCE and 1.11.0 fix; exact runtime route should remain limited."),
    "CVE-2024-7760": ("accepted_with_limits", "GitHub Advisory directly supports aim <=3.22.0 tracking-server CSRF/CORS issue and no patched version."),
    "CVE-2025-10284": ("accepted_with_limits", "GitHub Advisory directly supports BBOT unarchive arbitrary write/RCE and fixed 2.7.0."),
    "CVE-2025-27531": ("accepted_with_limits", "Apache OSS/source candidates directly support Apache InLong JDBC arbitrary-file-read issue in 1.13.0-2.1.0 and fixed 2.1.0."),
    "CVE-2025-43766": ("accepted_with_limits", "Liferay source candidate directly supports Style Books unrestricted upload; exact broad fixed-version matrix should be cross-checked component/release sources."),
    "CVE-2025-47884": ("accepted_with_limits", "Jenkins advisory source directly supports OIDC Provider Plugin token spoofing and fixed 111.v29fd614b_3617."),
    "CVE-2025-54947": ("accepted_with_limits", "Apache OSS/source candidates directly support StreamPark hard-coded key and 2.1.7 fix; exact cryptographic impact remains source-specific."),
}


def main():
    with open(PACK, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    review_fields = ["review_decision", "review_basis", "canonical_change_recommended"]
    for field in review_fields:
        if field not in fields:
            fields.append(field)

    pilot_ids = set(DECISIONS)
    pilot = []
    for row in rows[:20]:
        cid = row["cve_id"]
        decision, basis = DECISIONS[cid]
        row["review_decision"] = decision
        row["review_basis"] = basis
        row["canonical_change_recommended"] = "no" if decision == "accepted_with_limits" else "manual_review"
        pilot.append(row)

    with open(PACK, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    report_fields = [
        "cve_id", "review_decision", "review_basis", "canonical_change_recommended",
    ]
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=report_fields)
        writer.writeheader()
        for row in pilot:
            writer.writerow({k: row.get(k, "") for k in report_fields})

    print("pilot rows", len(pilot), "missing decisions", len(pilot_ids - {r["cve_id"] for r in pilot}))


if __name__ == "__main__":
    main()
