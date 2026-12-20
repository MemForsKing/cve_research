import csv
import os


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "per_cve_review", "semantic_review", "next_pending_review_results.csv")


DECISIONS = {
    "CVE-2025-56316": "Secondary gist directly names CVE-2025-56316, MingSoft MCMS 5.5.0-6.0.1, SQL injection/RCE/privilege escalation and 6.0.2 fix; primary/vendor corroboration not established.",
    "CVE-2025-61140": "Red Hat errata RHSA-2026:2180 directly associates CVE-2025-61140 with automation-portal; errata provides no technical/root-cause detail.",
    "CVE-2025-69872": "Red Hat errata RHSA-2026:36350 directly associates CVE-2025-69872 with Satellite foreman-mcp-server image; errata provides no technical/root-cause detail.",
    "CVE-2026-18948": "Red Hat RHOAI errata RHSA-2026:53261 directly associates CVE-2026-18948 with RHOAI 2.25.10; errata provides no technical/root-cause detail.",
    "CVE-2026-24015": "Apache oss-security primary/listing directly supports IoTDB 1.0.0-1.3.7 and 2.0.0-2.0.7, fixes 1.3.7/2.0.7 and insecure-default configuration.",
    "CVE-2026-24713": "Apache oss-security primary/listing directly supports IoTDB JEXL expression/input-validation issue, ranges 1.0.0-1.3.7/2.0.0-2.0.7 and fixes 1.3.7/2.0.7.",
    "CVE-2026-27575": "Vikunja vendor changelog directly supports CVE-2026-27575 weak-password-policy/persistent-session issues fixed in 2.0.0.",
    "CVE-2026-28368": "Red Hat errata RHSA-2026:25125 directly supports Undertow request smuggling via inconsistent header parsing and includes CVE-2026-28368.",
    "CVE-2026-40982": "Red Hat Bugzilla directly supports Spring Cloud Config directory traversal/arbitrary file access associated with CVE-2026-40982.",
    "CVE-2026-42811": "Apache oss-security primary/listing directly supports Polaris GCS credential scope broadening before 1.4.1.",
    "CVE-2026-44930": "Apache oss-security primary/listing directly supports CXF XKMS LDAP repository LDAP injection and fixed ranges 3.6.11/4.1.6/4.2.1.",
    "CVE-2026-50076": "Apache Fory primary security page directly supports before-1.1.0 deserialization checks bypass and 1.1.0 mitigation/fix.",
    "CVE-2026-65182": "Apache oss-security primary/listing directly supports Tomcat longest-prefix constraint bypass ranges and fixed 11.0.25/10.1.58/9.0.121.",
}


def main():
    with open(PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    for field in ("primary_review_decision", "primary_review_basis", "canonical_change_recommended"):
        if field not in fields:
            fields.append(field)

    for row in rows:
        cid = row["cve_id"]
        if cid in DECISIONS:
            row["primary_review_decision"] = "accepted_with_limits"
            row["primary_review_basis"] = DECISIONS[cid]
            row["canonical_change_recommended"] = "no; source limits require field-level review"

    with open(PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print("finalized", sum(r["primary_review_decision"] == "accepted_with_limits" for r in rows), "of", len(rows))


if __name__ == "__main__":
    main()
