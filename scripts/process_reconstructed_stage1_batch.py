import json
import os
import re


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QUEUE = os.path.join(ROOT, "data", "enrich_queue", "stage1_0000.json")
OUT = os.path.join(ROOT, "data", "deep_enriched", "stage1_0188.json")

FIELDS = [
    "affected_versions", "aliases", "attacker_input_requirements", "cisa_kev",
    "component", "cve_id", "cvss_v3_score", "cvss_v3_vector", "cvss_v4",
    "cwe", "default_config_vulnerable", "ecosystem", "entry_points_attack_surface",
    "fix_commit_url", "fixed_versions", "inconclusive_conditions", "language",
    "mitigations_workarounds", "not_reachable_conditions", "other_references",
    "package_identifiers", "presence_indicators", "public_exploit", "published_date",
    "reachable_conditions", "required_configuration", "research_confidence",
    "research_notes", "root_cause", "runtime_environment_preconditions",
    "runtime_verification", "software_category", "static_detection_patterns",
    "technical_description", "title", "vendor_advisory_url", "vendor_maintainer",
    "vex_justification", "vulnerability_class", "vulnerable_files_classes_artifacts",
    "vulnerable_functions_methods",
]


OVERRIDES = {
"CVE-2025-65548": dict(
 title="Cashu nutshell preimage-size validation failure",
 vendor_maintainer="cashubtc/nuts", component="nutshell mint token-spend handling",
 root_cause="The token-spend path does not validate the size of the NUT-14 preimage before storing it.",
 technical_description="NUT-14 token spending can store attacker-controlled preimage data without the intended size constraint, allowing mint database and disk resource exhaustion.",
 attacker_input_requirements="Ability to create or submit NUT-14 Cashu tokens and reach the mint spend path.", 
 entry_points_attack_surface="Network-facing Cashu mint/token-spend HTTP endpoints.",
 reachable_conditions="Affected nutshell versions and an attacker able to submit spend requests with oversized preimages.",
 not_reachable_conditions="Patched 0.18.0 or later; deployments where the mint spend path or NUT-14 is not reachable.",
 inconclusive_conditions="Exact storage and request limits, authentication requirements, and whether any deployed instance exposes NUT-14.",
 vulnerable_functions_methods="NUT-14 token creation/spending and preimage storage path (symbols not provided)",
 vulnerable_files_classes_artifacts="Cashu nutshell mint token-spend and database storage code.",
 runtime_verification="Test affected-versus-patched mint behavior with bounded synthetic preimages and storage quotas.",
 mitigations_workarounds="Upgrade nutshell to 0.18.0 or later; restrict/disable NUT-14 exposure and apply mint storage/request limits if possible.",
 research_confidence="High", public_exploit="Unknown"),
"CVE-2026-22584": dict(
 title="Uni2TS improper code generation allows code injection",
 vendor_maintainer="Salesforce", component="Uni2TS code generation/file handling",
 root_cause="User-controlled/generated content is placed into executable or executable-like content without adequate control.",
 technical_description="Uni2TS through 1.2.0 improperly controls code generation for data that can become executable content. Impact depends on the application context and whether attacker content reaches the affected generation path.",
 attacker_input_requirements="Ability to supply data/content processed by an affected Uni2TS deployment; exact execution trigger requires application integration review.",
 entry_points_attack_surface="Uni2TS application/API boundaries that accept externally controlled input.",
 reachable_conditions="Affected through 1.2.0 and attacker-controlled content reaches the vulnerable code-generation path in an executable-capable context.",
 not_reachable_conditions="Uni2TS 2.0.0 or later; contexts that do not process attacker-controlled data through the affected path.",
 inconclusive_conditions="Concrete source/sink symbols and platform-independent exploit prerequisites were not established in the supplied advisory text.",
 vulnerable_functions_methods="Uni2TS code-generation/file handling symbols not provided.",
 vulnerable_files_classes_artifacts="Uni2TS package code used to generate executable or executable-like files.",
 runtime_verification="Build a minimal isolated affected-version reproducer and verify whether supplied input reaches generated executable content.",
 mitigations_workarounds="Upgrade to Uni2TS 2.0.0 or later; isolate affected integrations and restrict untrusted input.",
 research_confidence="Medium", public_exploit="Unknown"),
"CVE-2025-66024": dict(
 title="XWiki Blog Application post title stored XSS",
 vendor_maintainer="XWiki Contrib", component="Blog Application",
 root_cause="The blog post title is inserted into an HTML title tag without escaping.",
 technical_description="Users with blog-create/edit rights can inject markup into a post title. The payload is stored and executes when the blog home page is viewed.",
 vendor_advisory_url="https://github.com/advisories/GHSA-h2xq-h7f9-vh6c",
 fix_commit_url="https://github.com/xwiki-contrib/application-blog/commit/cca87f0a0ed2e7e049d46d51f4a4d8f78b714ba",
 attacker_input_requirements="Blog-create/edit permissions and ability to persist a crafted post title.",
 entry_points_attack_surface="XWiki Blog Application title field and blog home page.",
 required_configuration="Blog Application 9.15 through 9.15.6 and a role permitted to create/edit posts.",
 reachable_conditions="An authorized attacker stores a title that breaks out of the HTML title context and a victim views the blog home page.",
 not_reachable_conditions="9.15.7 or later; deployments not rendering affected titles; users unable to create/edit posts.",
 inconclusive_conditions="Runtime availability of affected editor permissions and downstream XWiki/browser policy.",
 vulnerable_functions_methods="Blog post-title rendering/injection path (specific symbols not provided).",
 vulnerable_files_classes_artifacts="XWiki application-blog title rendering templates/components.",
 runtime_verification="Use a test XWiki instance and a harmless closing-title-tag probe; verify scripts do not execute after patch.",
 mitigations_workarounds="Upgrade to application-blog 9.15.7; no vendor workaround was identified.",
 research_confidence="High", public_exploit="Unknown"),
"CVE-2026-29191": dict(
 title="ZITADEL /saml-post endpoint 1-click account takeover XSS",
 vendor_maintainer="ZITADEL", component="Login V2 /saml-post",
 root_cause="The /saml-post endpoint insecurely redirects on url and reflects input without HTML encoding.",
 technical_description="An unauthenticated attacker can induce malicious JavaScript execution in a victim browser through URL scheme handling or reflected HTML. This can facilitate password reset/account takeover, mitigated for users with MFA/passwordless.",
 vendor_advisory_url="https://github.com/advisories/GHSA-pr34-2v5x-6qjq",
 attacker_input_requirements="Victim interaction and attacker control of url/id or reflected input sent to /saml-post.",
 entry_points_attack_surface="/saml-post HTTP endpoint.",
 required_configuration="ZITADEL 4.0.0 through 4.11.1; SAML IdP integration is not required.",
 reachable_conditions="Affected login V2 deployment exposes /saml-post and victim follows/loads attacker-controlled request.",
 not_reachable_conditions="4.12.0 or later; endpoint removed or blocked; affected action unavailable.",
 inconclusive_conditions="Browser behavior and victim session; MFA/passwordless status.",
 vulnerable_functions_methods="/saml-post url/id handling and response reflection.",
 vulnerable_files_classes_artifacts="ZITADEL Login V2 SAML POST endpoint.",
 runtime_verification="Use an isolated instance and non-executing probes to verify scheme/reflection handling.",
 mitigations_workarounds="Upgrade to 4.12.0 or later; otherwise WAF/reverse-proxy restrictions or remove endpoint exposure when SAML is unused.",
 research_confidence="High", public_exploit="Unknown"),
"CVE-2026-118264": dict(
 title="Echo rejected WebSocket upgrades bypass route middleware",
 vendor_maintainer="LabStack", component="Echo Proxy middleware",
 root_cause="Proxy middleware establishes a raw tunnel before validating the upstream upgrade response.",
 technical_description="A client WebSocket upgrade can cause an upstream keep-alive rejection to leave a connection whose later HTTP requests bypass Echo router and route middleware.",
 vendor_advisory_url="https://github.com/advisories/GHSA-cxf3-9h37-7rr8",
 fix_commit_url="https://github.com/labstack/echo/commit/3fb0ba7e17645bb65611e2a08875d0a2f65c421f",
 attacker_input_requirements="Ability to send upgrade requests to an exposed Echo Proxy route and influence an upstream rejected-upgrade response.",
 entry_points_attack_surface="Echo Proxy middleware routes accepting WebSocket upgrades.",
 required_configuration="Echo v4 4.0.0-4.16.0 or v5 5.0.0-5.4.0 and a suitable upstream/resource topology.",
 reachable_conditions="An accessible proxy route, cooperative upstream rejection with keep-alive, and protected upstream resource without independent authorization.",
 not_reachable_conditions="Patched versions; upstream closes connection; target enforces independent authorization.",
 inconclusive_conditions="Real deployments satisfying the cooperative-upstream topology.",
 vulnerable_functions_methods="Proxy; ProxyWithConfig; raw tunnel upgrade handling.",
 vulnerable_files_classes_artifacts="Echo middleware proxy implementation.",
 runtime_verification="Reproduce against isolated Echo and upstream test servers; verify post-rejection requests pass through route middleware.",
 mitigations_workarounds="Upgrade; reject upgrade requests before affected proxy routes or enforce authorization at upstream resources.",
 research_confidence="High", public_exploit="Unknown"),
"CVE-2026-42072": dict(
 title="NornicDB Bolt listener ignores configured address",
 vendor_maintainer="orneryd", component="NornicDB Bolt server",
 root_cause="The CLI/address configuration is not propagated to Bolt server configuration and wildcard binding is used.",
 technical_description="NornicDB's HTTP listener follows --address but the Bolt listener always binds wildcard interfaces, potentially exposing Bolt and default credentials on the network.",
 vendor_advisory_url="https://github.com/advisories/GHSA-2hp7-65r3-wv54",
 fix_commit_url="https://github.com/orneryd/NornicDB/commit/adce4f9a9fc7b6aada07c0bfa2d737cd7a6efaca",
 attacker_input_requirements="Network reachability to the wildcard Bolt listener; exploitability is increased by default credentials.",
 entry_points_attack_surface="NornicDB Bolt TCP listener.",
 required_configuration="Affected release and network interface exposure; default Bolt credentials increase impact.",
 reachable_conditions="Affected version listens on wildcard, attacker reaches Bolt port, and credentials/defaults are usable.",
 not_reachable_conditions="1.0.42-hotfix or later; host firewall/network isolation; correctly bound listener.",
 inconclusive_conditions="Whether deployed instances changed or disabled default credentials and exact listener behavior in later builds.",
 vulnerable_functions_methods="Server.ListenAndServe; CLI address propagation to bolt.Config.",
 vulnerable_files_classes_artifacts="pkg/bolt/server.go and cmd/nornicdb/main.go.",
 runtime_verification="Run in isolated network namespace and inspect listening addresses; test configured loopback versus wildcard.",
 mitigations_workarounds="Upgrade; firewall port 7687 and use non-default credentials/network isolation.",
 research_confidence="High", public_exploit="Unknown"),
"CVE-2026-64670": dict(
 title="Waline comment edit preview stored XSS",
 vendor_maintainer="Waline", component="@waline/client comment edit preview",
 root_cause="Raw stored comment content is rendered with marked and injected through v-html without sanitization.",
 technical_description="An attacker comment can contain HTML that fires in an administrator/comment-owner edit preview, enabling same-origin JWT theft and privilege escalation.",
 vendor_advisory_url="https://github.com/advisories/GHSA-crj3-q72p-ggqm",
 attacker_input_requirements="Ability to post a comment and persuade/trigger an admin or owner to open Edit.",
 entry_points_attack_surface="@waline/client CommentBox edit preview.",
 required_configuration="@waline/client 3.16.2 or earlier with vulnerable edit-preview code.",
 reachable_conditions="Admin/owner edits attacker comment and vulnerable preview node mounts/renders raw orig.",
 not_reachable_conditions="Patched/alternative client; edit unavailable; sanitization applied; no victim with privileged JWT.",
 inconclusive_conditions="No fixed version/advisory patch is listed; deployable versions and exact browser/CSP behavior require review.",
 vulnerable_functions_methods="parseMarkdown and CommentBox edit-preview/watch path.",
 vulnerable_files_classes_artifacts="packages/client/src/utils/markdown.ts and CommentBox.vue.",
 runtime_verification="Use harmless DOM mutation probe in isolated browser and verify preview sanitization.",
 mitigations_workarounds="No vendor patch identified; restrict comment editing, disable edit preview, and use CSP plus controlled dependency/build mitigation.",
 research_confidence="High", public_exploit="Unknown"),
"CVE-2026-47252": dict(
 title="Anyquery authenticated virtual-table command execution",
 vendor_maintainer="julien040", component="Anyquery Brave/Chrome/Edge/Safari virtual tables",
 root_cause="Authenticated write access to affected virtual tables reaches operating-system command execution.",
 technical_description="Prior to 0.4.5, authenticated users with INSERT or UPDATE access to affected macOS virtual tables may execute operating-system commands.",
 attacker_input_requirements="Authenticated application access and INSERT/UPDATE capability on affected macOS virtual tables.",
 entry_points_attack_surface="Affected macOS virtual-table INSERT/UPDATE interfaces.",
 required_configuration="Anyquery before 0.4.5 on macOS and writable affected virtual table.",
 reachable_conditions="Authenticated attacker with required write access supplies triggerable input and affected virtual-table code reaches command execution.",
 not_reachable_conditions="0.4.5 or later; non-affected platform/table; insufficient authenticated privileges.",
 inconclusive_conditions="Exact virtual-table symbols, command sink, privilege level and macOS configuration.",
 vulnerable_functions_methods="Affected macOS virtual-table INSERT/UPDATE paths (symbols not provided).",
 vulnerable_files_classes_artifacts="Anyquery plugins/brave, chrome, edge, and safari.",
 runtime_verification="Isolated macOS test with harmless command and least-privilege account.",
 mitigations_workarounds="Upgrade to 0.4.5 or later and restrict virtual-table write access.",
 research_confidence="Medium", public_exploit="Unknown"),
"CVE-2026-41070": dict(
 title="OpenVPN auth OAuth2 redirect/flow authentication weakness",
 vendor_maintainer="jkroepke", component="openvpn-auth-oauth2 OIDC flows",
 root_cause="OIDC redirect/authentication flow does not preserve the intended authentication control.",
 technical_description="Affected releases from 1.26.3 before 1.27.3 have an authentication-control weakness in OIDC flows; exact exploit mechanics require source/advisory review.",
 attacker_input_requirements="Ability to interact with affected OIDC/redirect flow.",
 entry_points_attack_surface="openvpn-auth-oauth2 HTTP/OIDC endpoints.",
 required_configuration="Affected version 1.26.3 through 1.27.2 and reachable auth OAuth2 flow.",
 reachable_conditions="Attacker can manipulate the affected flow according to the upstream advisory/source.",
 not_reachable_conditions="1.27.3 or later or flow unavailable.",
 inconclusive_conditions="Precise CWE-287 exploit sequence and symbols are not established by the supplied text.",
 vulnerable_functions_methods="OIDC redirect/authentication flow symbols not provided.",
 vulnerable_files_classes_artifacts="openvpn-auth-oauth2 OIDC flow implementation.",
 runtime_verification="Review source and run isolated OIDC replay/state tests.",
 mitigations_workarounds="Upgrade to 1.27.3 or later; restrict access until patched.",
 research_confidence="Low", public_exploit="Unknown"),
"CVE-2026-30966": dict(
 title="Parse Server internal-table authorization weakness",
 vendor_maintainer="Parse Platform", component="Parse Server internal tables",
 root_cause="Internal-table access controls do not enforce the intended authorization boundary.",
 technical_description="Prior to 9.5.2-alpha.7 and 8.6.20, Parse Server internal tables were exposed or insufficiently protected; exact affected operations require source/advisory review.",
 attacker_input_requirements="Network/API access and permissions insufficient for the exposed internal-table operation.",
 entry_points_attack_surface="Parse Server REST/GraphQL/internal-table APIs.",
 required_configuration="Affected Parse Server branches and reachable internal-table APIs.",
 reachable_conditions="An attacker can reach an internal-table operation whose authorization check is insufficient.",
 not_reachable_conditions="Patched branches; internal APIs unavailable; intended authorization is enforced.",
 inconclusive_conditions="Exact operations and symbols were not provided.",
 vulnerable_functions_methods="Internal-table authorization/data-access functions.",
 vulnerable_files_classes_artifacts="Parse Server internal-table controllers and schemas.",
 runtime_verification="Test authorization matrix against isolated patched and affected instances.",
 mitigations_workarounds="Upgrade to 9.5.2-alpha.7 or 8.6.20 or later and restrict internal API exposure.",
 research_confidence="Medium", public_exploit="Unknown"),
"CVE-2025-25196": dict(
 title="OpenFGA authorization bypass in affected deployments",
 vendor_maintainer="OpenFGA", component="OpenFGA authorization engine",
 root_cause="A specific authorization check or Helm/Docker deployment path is insufficient.",
 technical_description="Affected OpenFGA versions below 1.8.4 (Helm chart below 0.2.22) are reported vulnerable; exact CWE-285 mechanics require source/advisory review.",
 attacker_input_requirements="Ability to submit authorization requests or data to the affected deployment.",
 entry_points_attack_surface="OpenFGA API/authorization evaluation.",
 required_configuration="OpenFGA below 1.8.4 or Helm chart below 0.2.22.",
 reachable_conditions="Attacker supplies an authorization request/data shape reaching the vulnerable check.",
 not_reachable_conditions="Patched OpenFGA/chart or request shape is not affected.",
 inconclusive_conditions="Precise relation/check bypass and symbols not established in supplied text.",
 vulnerable_functions_methods="Authorization-check functions (symbols not provided).",
 vulnerable_files_classes_artifacts="OpenFGA authorization engine.",
 runtime_verification="Run authorization matrix and affected-version reproducer in isolated environment.",
 mitigations_workarounds="Upgrade OpenFGA and Helm chart; restrict API exposure.",
 research_confidence="Low", public_exploit="Unknown"),
"CVE-2026-66756": dict(
 title="Apache Tika alternate-path protection weakness",
 vendor_maintainer="Apache Software Foundation", component="Apache Tika",
 root_cause="Alternate-path handling is not adequately protected.",
 technical_description="Apache Tika 4.0.0-alpha-1 before 4.0.0-beta-1 has improper protection of an alternate path.",
 attacker_input_requirements="Ability to supply or trigger the alternate-path input processed by Tika.",
 entry_points_attack_surface="Tika parsing/application alternate-path handling.",
 required_configuration="Affected 4.0.0-alpha-1 through pre-beta-1.",
 reachable_conditions="Attacker-controlled input reaches the alternate-path handling described by the advisory.",
 not_reachable_conditions="4.0.0-beta-1 or later or alternate path unavailable.",
 inconclusive_conditions="Mechanism and exact symbols are not established by the supplied description.",
 vulnerable_functions_methods="Alternate-path handling symbols not provided.",
 vulnerable_files_classes_artifacts="Apache Tika alternate-path implementation.",
 runtime_verification="Review patch/source and test isolated parser behavior.",
 mitigations_workarounds="Upgrade to 4.0.0-beta-1 or later.",
 research_confidence="Low", public_exploit="Unknown"),
"CVE-2026-44895": dict(
 title="GitLab MCP Server unauthenticated wildcard-CORS HTTP transport",
 vendor_maintainer="GitLab MCP Server project", component="HTTP transport",
 root_cause="The HTTP transport has no authentication and wildcard cross-origin policy.",
 technical_description="The HTTP transport in src/transport.ts is unauthenticated and accepts wildcard cross-origin access, allowing browser-origin abuse where credentials/tools are reachable.",
 attacker_input_requirements="Network/browser access to the MCP HTTP transport and a victim/available tool/session.",
 entry_points_attack_surface="MCP HTTP/SSE transport and tool endpoints.",
 required_configuration="Affected version before 0.6.0 with HTTP transport exposed.",
 reachable_conditions="Attacker origin can reach transport and invoke exposed tools without authentication.",
 not_reachable_conditions="0.6.0 or later; non-browser/isolated loopback; authentication and restrictive CORS.",
 inconclusive_conditions="Deployment-specific browser and network topology.",
 vulnerable_functions_methods="src/transport.ts HTTP transport.",
 vulnerable_files_classes_artifacts="src/transport.ts.",
 runtime_verification="Test OPTIONS/preflight and tool invocation from isolated origins.",
 mitigations_workarounds="Upgrade to 0.6.0 or later; bind loopback and add authentication/origin allowlisting.",
 research_confidence="High", public_exploit="Unknown"),
"CVE-2026-48814": dict(
 title="Network-AI MCP SSE unauthenticated cross-origin invocation",
 vendor_maintainer="Network-AI", component="MCP SSE server",
 root_cause="SSE MCP server does not authenticate and permits cross-origin invocation.",
 technical_description="Network-AI 5.7.1 and earlier allows unauthenticated cross-origin MCP tool invocation due to an empty or missing authentication configuration.",
 attacker_input_requirements="Browser/network reachability to the SSE server and exposed MCP tools.",
 entry_points_attack_surface="MCP SSE endpoint and tool invocation.",
 required_configuration="Network-AI 5.7.1 or earlier with affected SSE server exposed.",
 reachable_conditions="Attacker origin reaches SSE endpoint and invokes tools without authentication.",
 not_reachable_conditions="Patched/newer configuration; authentication and origin restrictions; no reachable SSE endpoint.",
 inconclusive_conditions="Precise package fix and deployment defaults require upstream source review.",
 vulnerable_functions_methods="MCP SSE server/tool-registration path.",
 vulnerable_files_classes_artifacts="Network-AI MCP SSE server implementation.",
 runtime_verification="Test cross-origin SSE connection and tool call in isolated environment.",
 mitigations_workarounds="Upgrade where available; authenticate and restrict origins/network exposure.",
 research_confidence="Medium", public_exploit="Unknown"),
"CVE-2024-21175": dict(
 title="Oracle WebLogic Server Core memory corruption",
 vendor_maintainer="Oracle", component="Oracle WebLogic Server Core",
 root_cause="A memory-safety/alternate-path flaw in Core is reported by NVD; supplied data does not establish a source-level root cause.",
 technical_description="A vulnerability in Oracle WebLogic Server Core affects supported 12.2.1.4.0 and 14.1.1.0.0 releases and can be remotely exploitable without authentication in applicable configurations.",
 attacker_input_requirements="Network access to an affected WebLogic service; exact protocol/request path not established.",
 entry_points_attack_surface="Oracle WebLogic Server network services.",
 required_configuration="Affected supported release and reachable vulnerable Core feature.",
 reachable_conditions="Attacker reaches affected service/component in an exposed deployment.",
 not_reachable_conditions="Unaffected release/configuration or service not exposed.",
 inconclusive_conditions="Exact CWE-787 sink, source-level function, and exploit conditions require Oracle/NVD source review.",
 vulnerable_functions_methods="WebLogic Core functions not provided.",
 vulnerable_files_classes_artifacts="Oracle WebLogic Server Core.",
 runtime_verification="Apply Oracle CPU guidance and validate patched builds; avoid unsupported exploit reproduction.",
 mitigations_workarounds="Apply Oracle's applicable security update and restrict exposed WebLogic endpoints.",
 research_confidence="Low", public_exploit="Unknown"),
}


def primary_ref(item):
    text = item.get("osv_advisory_details", "")
    urls = re.findall(r"https://[^)\s]+", text)
    return urls[0].rstrip(".") if urls else ""


def clean(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def build_record(item):
    cid = item["cve_id"]
    ov = OVERRIDES[cid]
    langs = [x.strip() for x in item["languages"].split(";") if x.strip()]
    ecos = [x.strip() for x in item["ecosystems"].split(";") if x.strip()]
    packages = [x.strip() for x in item["packages"].split(";") if x.strip()]
    category = "Library/Framework" if ecos and ecos[0] in ("PyPI", "npm", "Go", "Maven") else "Platform/Server"
    record = {
        "affected_versions": item["affected_versions"],
        "aliases": item["aliases"],
        "attacker_input_requirements": ov.get("attacker_input_requirements", ""),
        "cisa_kev": item["cisa_kev"],
        "component": ov.get("component", item["packages"]),
        "cve_id": cid,
        "cvss_v3_score": item["cvss_v3_score"],
        "cvss_v3_vector": item["cvss_v3_vector"],
        "cvss_v4": item["cvss_v4"],
        "cwe": item["cwe"],
        "default_config_vulnerable": ov.get("default_config_vulnerable", "Unknown - deployment/application configuration required"),
        "ecosystem": item["ecosystems"],
        "entry_points_attack_surface": ov.get("entry_points_attack_surface", ""),
        "fix_commit_url": ov.get("fix_commit_url", item["fix_urls"] or "Unknown"),
        "fixed_versions": item["fixed_versions"] or "Unknown/no patch listed",
        "inconclusive_conditions": ov.get("inconclusive_conditions", ""),
        "language": langs[0] if langs else "Unknown",
        "mitigations_workarounds": ov.get("mitigations_workarounds", ""),
        "not_reachable_conditions": ov.get("not_reachable_conditions", ""),
        "other_references": item["other_references"],
        "package_identifiers": "; ".join(packages),
        "presence_indicators": ov.get("presence_indicators", "Affected package/version and evidence that the vulnerable component or code path is deployed."),
        "public_exploit": ov.get("public_exploit", "Unknown"),
        "published_date": item["published_date"],
        "reachable_conditions": ov.get("reachable_conditions", ""),
        "required_configuration": ov.get("required_configuration", "Affected version and deployment-specific vulnerable feature exposure."),
        "research_confidence": ov.get("research_confidence", "Medium"),
        "research_notes": "Synthesized from supplied NVD/OSV advisory text" + (" and primary GitHub advisory review." if ov.get("vendor_advisory_url") else "."),
        "root_cause": ov.get("root_cause", ""),
        "runtime_environment_preconditions": ov.get("runtime_environment_preconditions", "Deployment-specific runtime and network/application configuration."),
        "runtime_verification": ov.get("runtime_verification", ""),
        "software_category": ov.get("software_category", category),
        "static_detection_patterns": ov.get("static_detection_patterns", "Identify affected package/version and the named vulnerable component/code path."),
        "technical_description": ov.get("technical_description", item["nvd_description"]),
        "title": ov["title"],
        "vendor_advisory_url": ov.get("vendor_advisory_url", item["vendor_advisory_urls"] or primary_ref(item)),
        "vendor_maintainer": ov.get("vendor_maintainer", ""),
        "vex_justification": ov.get("vex_justification", "At least one deployment/application precondition requires validation; use status not_affected only when the affected component/code path or exposure is proven absent."),
        "vulnerability_class": ov.get("vulnerability_class", item["cwe"]),
        "vulnerable_files_classes_artifacts": ov.get("vulnerable_files_classes_artifacts", ""),
        "vulnerable_functions_methods": ov.get("vulnerable_functions_methods", ""),
    }
    for key in FIELDS:
        record.setdefault(key, "")
        record[key] = clean(record[key])
    return record


def main():
    with open(QUEUE, encoding="utf-8") as f:
        queue = json.load(f)
    items = queue["items"]
    missing = [item["cve_id"] for item in items if item["cve_id"] not in OVERRIDES]
    if missing:
        raise SystemExit("Missing overrides: " + ", ".join(missing))
    records = [build_record(item) for item in items]
    output = {"batch_id": "stage1_0188", "stage": "stage1", "web_verified": False, "records": records}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)
        f.write("\n")
    print(f"Wrote {len(records)} records to {OUT}")


if __name__ == "__main__":
    main()
