# agents/nodes.py
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.runnables import RunnableConfig

from llm_factory import invoke_llm_with_failover
from state_schema import AgentState, canonicalize_control_name, normalize_findings_list
from tools.agent_tools import (
    enrich_and_prioritize_cves,
    load_bfsi_compliance_kb,
    passive_asn_lookup,
    passive_dangling_cname_check,
    passive_email_dns_posture,
    passive_infrastructure_profile,
    passive_subdomain_recon,
    resolve_hosts_to_ips,
)
from utils.history import save_scan_snapshot
from utils.logging_config import get_logger
from utils.risk_scoring import compute_bfsi_risk_metrics

logger = get_logger(__name__)
BASE_DIR = Path(__file__).resolve().parent.parent


def _extract_json_object(text: str) -> Dict[str, Any]:
    """Safely extracts a JSON object from LLM output."""
    cleaned = re.sub(r"```(?:json)?", "", text, flags=re.IGNORECASE).replace("```", "").strip()
    start_idx = cleaned.find("{")
    end_idx = cleaned.rfind("}")
    if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
        cleaned = cleaned[start_idx : end_idx + 1]
    return json.loads(cleaned)


def sanitize_report_markdown(
    markdown_text: str, expected_date: Optional[str] = None
) -> str:
    """
    Normalizes LLM-generated Markdown so both .md and .pdf outputs are free of
    HTML <br> tags, smart Unicode dashes, non-breaking spaces, and stale dates.
    """
    replacements = {
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "--",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "-",
        "\u2026": "...",
        "\u00a0": " ",
        "\u202f": " ",
        "\u200b": "",
        "\u2192": "->",
        "\u2190": "<-",
        "\u2265": ">=",
        "\u2264": "<=",
    }
    cleaned = markdown_text or ""
    for src, dst in replacements.items():
        cleaned = cleaned.replace(src, dst)
    cleaned = re.sub(r"<br\s*/?>", "; ", cleaned, flags=re.IGNORECASE)
    if expected_date:
        cleaned = re.sub(
            r"(?im)^(\*\*(?:Assessment\s+)?Date:\*\*).*$",
            rf"\1 {expected_date}  ",
            cleaned,
        )
    return cleaned.strip() + "\n"


def supervisor_node(state: AgentState) -> Dict[str, Any]:
    """
    Deterministic Policy Router: Evaluates global state and routes to the next
    specialized node without burning free-tier LLM quota on deterministic transitions.
    """
    logs = list(state.get("execution_log", []))

    done_osint = any("[OSINT]" in entry for entry in logs)
    done_infra = any("[INFRA]" in entry for entry in logs)
    done_vuln = any("[VULN]" in entry for entry in logs)
    done_report = any("[REPORT]" in entry for entry in logs)

    email_issues = (state.get("email_dns_posture") or {}).get("issues", [])
    has_vuln_signals = bool(
        state.get("infrastructure_map")
        or state.get("expired_certificates")
        or state.get("dangling_cnames")
        or email_issues
    )

    if not done_osint:
        expected_next = "osint_agent"
        directive = "Execute passive Certificate Transparency, DNS/DoH, email trust, and ASN reconnaissance."
    elif not done_infra and state.get("resolved_ips"):
        expected_next = "infra_agent"
        directive = "Profile resolved IPv4 surface passively via Shodan InternetDB."
    elif not done_vuln and has_vuln_signals:
        expected_next = "vuln_agent"
        directive = "Enrich CVEs via CISA KEV + EPSS + NVD and map findings to BFSI regulatory controls."
    elif not done_report:
        expected_next = "report_agent"
        directive = "Synthesize deterministic Risk Score and CISO-ready BFSI compliance report."
    else:
        expected_next = "FINISH"
        directive = "All passive reconnaissance, compliance mapping, and reporting stages complete."

    logs.append(f"[SUPERVISOR] Policy Route -> {expected_next} | {directive}")
    logger.info("Supervisor routed %s -> %s", state.get("target_domain"), expected_next)

    return {
        "next_node": expected_next,
        "execution_log": logs,
    }


def osint_agent_node(state: AgentState) -> Dict[str, Any]:
    """
    BFSI Asset & OSINT Mapper: Passive crt.sh recon, concurrent 3-tier DNS resolution,
    passive email/DNS trust posture (SPF/DMARC/MX/CAA), dangling CNAME check, and ASN lookup.
    """
    target = state["target_domain"]
    logs = list(state.get("execution_log", []))
    errors = list(state.get("errors", []))

    crt_data = json.loads(passive_subdomain_recon.invoke({"domain": target}))
    subdomains = crt_data.get("subdomains", [target])
    expired_certs = crt_data.get("expired_certificates_sample", [])
    errors.extend(crt_data.get("errors", []))

    dns_data = json.loads(resolve_hosts_to_ips.invoke({"subdomains": subdomains}))
    resolved_ips = dns_data.get("unique_ips", [])
    subdomain_ip_map = dns_data.get("subdomain_ip_map", {})
    errors.extend(dns_data.get("errors", []))

    for cert in expired_certs:
        cert["resolves_dns"] = bool(subdomain_ip_map.get(cert.get("subdomain", "")))

    email_posture = json.loads(passive_email_dns_posture.invoke({"domain": target}))
    dangling_cnames = json.loads(passive_dangling_cname_check.invoke({"subdomains": subdomains}))

    asn_details: Dict[str, Any] = {}
    target_asn = "Unknown"
    if resolved_ips:
        asn_details = json.loads(passive_asn_lookup.invoke({"ip_address": resolved_ips[0]}))
        target_asn = f"{asn_details.get('asn', 'Unknown')} ({asn_details.get('org_name', 'Unknown')})"

    logs.append(
        f"[OSINT] Discovered {len(subdomains)} prioritized subdomains, "
        f"{len(resolved_ips)} unique IPs, {len(expired_certs)} unrenewed expired cert records, "
        f"{len(dangling_cnames)} dangling CNAMEs, {len(email_posture.get('issues', []))} email/DNS trust gaps, "
        f"ASN: {target_asn}."
    )

    return {
        "target_asn": target_asn,
        "discovered_subdomains": subdomains,
        "resolved_ips": resolved_ips,
        "subdomain_ip_map": subdomain_ip_map,
        "expired_certificates": expired_certs,
        "asn_details": asn_details,
        "email_dns_posture": email_posture,
        "dangling_cnames": dangling_cnames,
        "execution_log": logs,
        "errors": errors,
    }


def infra_agent_node(state: AgentState) -> Dict[str, Any]:
    """Infrastructure & Service Profiler: Concurrent passive Shodan InternetDB telemetry."""
    ips = state.get("resolved_ips", [])
    logs = list(state.get("execution_log", []))

    infra_map = json.loads(passive_infrastructure_profile.invoke({"ip_addresses": ips}))

    total_ports = sum(len(info.get("ports", [])) for info in infra_map.values())
    total_cves = sum(len(info.get("vulns", [])) for info in infra_map.values())
    total_alerts = sum(len(info.get("bfsi_port_alerts", [])) for info in infra_map.values())

    logs.append(
        f"[INFRA] Passively profiled {len(infra_map)} IP(s): "
        f"{total_ports} open ports, {total_cves} raw CVEs, {total_alerts} BFSI port alerts."
    )

    return {
        "infrastructure_map": infra_map,
        "execution_log": logs,
    }


def _find_cve_asset_map(infra_map: Dict[str, Dict[str, Any]], default_asset: str) -> Dict[str, str]:
    cve_to_ip: Dict[str, str] = {}
    for ip, info in infra_map.items():
        for cve in info.get("vulns", []):
            cve_key = str(cve).strip().upper()
            if cve_key not in cve_to_ip:
                cve_to_ip[cve_key] = ip
    return cve_to_ip


def _reconcile_findings(
    llm_findings: List[Dict[str, Any]],
    target_domain: str,
    infra_map: Dict[str, Dict[str, Any]],
    enriched_cves: List[Dict[str, Any]],
    expired_certificates: List[Dict[str, Any]],
    email_dns_posture: Dict[str, Any],
    dangling_cnames: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Deterministic Compliance Guardrail:
    - Enforces ground-truth CVSS, CISA KEV, and EPSS metrics on matching CVE findings.
    - Guarantees high-risk deterministic signals (KEV CVEs, BFSI port alerts, third-party
      appliances, expired certs, dangling CNAMEs, email/DNS gaps) are never dropped by the LLM.
    """
    normalized = normalize_findings_list(llm_findings)
    cve_asset_map = _find_cve_asset_map(infra_map, target_domain)
    enriched_by_id = {c["cve_id"].upper(): c for c in enriched_cves if c.get("cve_id")}

    # 1. Ground-truth telemetry enforcement on LLM findings
    seen_ids = set()
    seen_titles_lower = set()
    for f in normalized:
        fid_upper = str(f.get("finding_id", "")).strip().upper()
        seen_ids.add(fid_upper)
        seen_titles_lower.add(str(f.get("title", "")).lower())

        if fid_upper in enriched_by_id:
            src = enriched_by_id[fid_upper]
            f["base_cvss"] = str(src.get("cvss_score", f.get("base_cvss", "N/A")))
            f["in_cisa_kev"] = bool(src.get("in_cisa_kev", False))
            f["epss_score"] = src.get("epss_score")
            f["epss_percentile"] = src.get("epss_percentile")
            if f["in_cisa_kev"] and f["adjusted_severity"] not in ("CRITICAL",):
                f["adjusted_severity"] = "CRITICAL"
            if src.get("epss_score") is not None and float(src["epss_score"]) >= 0.5:
                if f["adjusted_severity"] in ("LOW", "MEDIUM"):
                    f["adjusted_severity"] = "HIGH"
            if f["asset"] in ("", "target", target_domain) and fid_upper in cve_asset_map:
                f["asset"] = cve_asset_map[fid_upper]

    # 2. Ensure every enriched CVE is present
    for cve_id, src in enriched_by_id.items():
        if cve_id not in seen_ids:
            epss_val = src.get("epss_score")
            is_high_epss = epss_val is not None and float(epss_val) >= 0.5
            sev = "CRITICAL" if src.get("in_cisa_kev") else ("HIGH" if is_high_epss else src.get("severity", "HIGH"))
            if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                sev = "HIGH"
            controls = ["PCI-DSS Req 6.3", "RBI 2026 Para 98", "RBI 2026 Paras 151-155"]
            if src.get("known_ransomware_dora_11") or src.get("in_cisa_kev"):
                controls.append("DORA Art. 11")
            normalized.append(
                {
                    "finding_id": cve_id,
                    "asset": cve_asset_map.get(cve_id, target_domain),
                    "title": (src.get("description") or cve_id)[:95],
                    "base_cvss": str(src.get("cvss_score", "N/A")),
                    "epss_score": epss_val,
                    "epss_percentile": src.get("epss_percentile"),
                    "in_cisa_kev": bool(src.get("in_cisa_kev", False)),
                    "adjusted_severity": sev,
                    "violated_controls": controls,
                    "rationale": "Deterministic inclusion from CISA KEV/EPSS/NVD enrichment.",
                    "remediation": "Apply vendor security patch immediately and restrict external exposure.",
                }
            )
            seen_ids.add(cve_id)

    # 3. Ensure every BFSI sensitive port alert is present
    for ip, info in infra_map.items():
        for alert in info.get("bfsi_port_alerts", []):
            port_num = alert.split(":")[0].replace("Port ", "").strip()
            port_key = f"PORT-{port_num}"
            if not any(port_key in fid for fid in seen_ids) and not any(
                f"port {port_num}" in t or f"({port_num})" in t for t in seen_titles_lower
            ):
                is_crit_port = port_num in ("3389", "22", "445", "873", "1433", "3306", "5432", "6379", "27017")
                if port_num in ("22", "3389"):
                    controls = ["NYDFS Sec 500.12", "RBI 2026 Paras 104/105/110"]
                elif port_num in ("1433", "3306", "5432", "6379", "27017"):
                    controls = ["PCI-DSS Req 11.2", "RBI 2026 Para 98"]
                else:
                    controls = ["NYDFS Sec 500.15", "RBI 2026 Para 140"]
                if port_num in ("445", "873", "3389"):
                    controls.append("DORA Art. 11")
                normalized.append(
                    {
                        "finding_id": f"PORT-{port_num}",
                        "asset": ip,
                        "title": alert,
                        "base_cvss": "N/A",
                        "epss_score": None,
                        "epss_percentile": None,
                        "in_cisa_kev": False,
                        "adjusted_severity": "CRITICAL" if is_crit_port else "HIGH",
                        "violated_controls": controls,
                        "rationale": "Deterministic perimeter exposure alert from passive Shodan InternetDB telemetry.",
                        "remediation": "Restrict management/database ports behind VPN + MFA or enforce strict TLS.",
                    }
                )
                seen_ids.add(port_key)

        # Third-party supply-chain appliances (DORA Art. 28 / RBI Para 126) - deduplicated per IP/vendor
        for cpe in info.get("supply_chain_cpes", []):
            cpe_low = cpe.lower()
            vendor_token = cpe_low.split(":")[2] if len(cpe_low.split(":")) > 2 else cpe_low
            already_covered = any(
                (f.get("asset") == ip or ip in str(f.get("title", "")))
                and (
                    any(
                        ctrl in ("DORA Art. 28", "RBI 2026 Para 126")
                        for ctrl in (f.get("violated_controls") or [])
                    )
                    or vendor_token in str(f.get("title", "")).lower()
                    or "supply" in str(f.get("finding_id", "")).lower()
                    or "appliance" in str(f.get("title", "")).lower()
                )
                for f in normalized
            )
            if not already_covered:
                normalized.append(
                    {
                        "finding_id": f"SUPPLY-CHAIN-{vendor_token.upper()[:10]}",
                        "asset": ip,
                        "title": f"Third-Party Perimeter Appliance Exposed: {cpe}",
                        "base_cvss": "N/A",
                        "epss_score": None,
                        "epss_percentile": None,
                        "in_cisa_kev": False,
                        "adjusted_severity": "HIGH",
                        "violated_controls": ["DORA Art. 28", "RBI 2026 Para 126"],
                        "rationale": "Exposed enterprise perimeter vendor technology requires ICT third-party governance.",
                        "remediation": "Verify vendor patch currency, management plane isolation, and incident SLA.",
                    }
                )

    # 4. Ensure unrenewed expired SSL certificates are preserved (split resolving vs non-resolving)
    resolving_expired = [c for c in expired_certificates if c.get("resolves_dns", True)]
    non_resolving_expired = [c for c in expired_certificates if not c.get("resolves_dns", True)]
    has_cert_finding = any(
        "cert" in str(f.get("finding_id", "")).lower()
        or "expired" in str(f.get("title", "")).lower()
        or "tls" in str(f.get("title", "")).lower()
        for f in normalized
    )
    if resolving_expired and not has_cert_finding:
        sample = resolving_expired[0]
        is_pay = any(kw in sample.get("subdomain", "") for kw in ("pay", "secure", "checkout", "api", "auth"))
        normalized.append(
            {
                "finding_id": "CERT-EXPIRED",
                "asset": sample.get("subdomain", target_domain),
                "title": f"Unrenewed Expired SSL/TLS Certificate(s) on Active Host ({len(resolving_expired)} record(s))",
                "base_cvss": "N/A",
                "epss_score": None,
                "epss_percentile": None,
                "in_cisa_kev": False,
                "adjusted_severity": "CRITICAL" if is_pay else "HIGH",
                "violated_controls": ["PCI-DSS Req 4.2", "RBI 2026 Para 140"],
                "rationale": "Resolving subdomain has no newer valid certificate in CT logs.",
                "remediation": "Renew and deploy valid TLS certificates immediately and automate lifecycle monitoring.",
            }
        )
    elif non_resolving_expired and not has_cert_finding:
        sample = non_resolving_expired[0]
        normalized.append(
            {
                "finding_id": "CERT-HISTORICAL-UNRESOLVED",
                "asset": sample.get("subdomain", target_domain),
                "title": f"Historical Unrenewed CT Certificate(s) on Non-Resolving Subdomain(s) ({len(non_resolving_expired)})",
                "base_cvss": "N/A",
                "epss_score": None,
                "epss_percentile": None,
                "in_cisa_kev": False,
                "adjusted_severity": "LOW",
                "violated_controls": ["RBI 2026 Para 49"],
                "rationale": "CT logs show expired certificates for subdomains that no longer resolve in public DNS.",
                "remediation": "Confirm host decommissioning and remove any stale DNS/CT inventory references.",
            }
        )

    # 5. Ensure dangling CNAMEs are preserved
    for cname_rec in dangling_cnames:
        sub = cname_rec.get("subdomain", target_domain)
        if not any(
            "cname" in str(f.get("finding_id", "")).lower()
            or "takeover" in str(f.get("title", "")).lower()
            or sub in str(f.get("title", "")).lower()
            for f in normalized
        ):
            is_high_value = any(kw in sub for kw in ("pay", "api", "auth", "login", "portal"))
            normalized.append(
                {
                    "finding_id": f"DNS-CNAME-{sub.split('.')[0].upper()[:12]}",
                    "asset": sub,
                    "title": f"Dangling CNAME Record -> {cname_rec.get('cname_target', 'NXDOMAIN')}",
                    "base_cvss": "N/A",
                    "epss_score": None,
                    "epss_percentile": None,
                    "in_cisa_kev": False,
                    "adjusted_severity": "CRITICAL" if is_high_value else "HIGH",
                    "violated_controls": ["DORA Art. 9", "GLBA Safeguards", "RBI 2026 Para 49"],
                    "rationale": cname_rec.get("reason", "Unresolvable CNAME target exposes subdomain takeover risk."),
                    "remediation": "Remove stale CNAME DNS record or reclaim the referenced third-party resource.",
                }
            )

    # 6. Ensure passive Email/DNS trust gaps (DMARC/SPF/CAA) are preserved with tailored remediation
    email_issues = (email_dns_posture or {}).get("issues", []) or []
    if email_issues:
        has_email_or_caa_finding = any(
            any(k in str(f.get("finding_id", "")).lower() for k in ("dmarc", "spf", "email", "dns-trust", "caa"))
            or any(k in str(f.get("title", "")).lower() for k in ("dmarc", "spf", "spoofing", "caa", "email"))
            for f in normalized
        )
        if not has_email_or_caa_finding:
            dmarc_present = bool(email_dns_posture.get("dmarc_present", False))
            dmarc_policy = str(email_dns_posture.get("dmarc_policy", "missing"))
            spf_present = bool(email_dns_posture.get("spf_present", False))
            spf_policy = str(email_dns_posture.get("spf_policy", "missing"))
            caa_present = bool(email_dns_posture.get("caa_present", False))

            remediation_steps: List[str] = []
            controls: List[str] = []
            if not spf_present:
                remediation_steps.append("Publish an SPF TXT record ending with '-all'")
            elif spf_policy in ("permissive (+all)", "neutral (?all)", "softfail (~all)"):
                remediation_steps.append(f"Tighten SPF policy from '{spf_policy}' to strict '-all'")

            if not dmarc_present:
                remediation_steps.append("Publish a DMARC TXT record at _dmarc with 'p=reject'")
            elif dmarc_policy == "none":
                remediation_steps.append("Upgrade DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'")

            if not caa_present:
                remediation_steps.append("Publish a DNS CAA record restricting authorized Certificate Authorities")

            has_email_gap = (not dmarc_present) or dmarc_policy == "none" or (not spf_present) or spf_policy in ("permissive (+all)", "neutral (?all)", "softfail (~all)")
            if has_email_gap:
                controls.extend(["DORA Art. 9", "NYDFS Sec 500.16", "RBI 2026 Paras 175-190", "CERT-In 2022 Directions"])
            if not caa_present:
                controls.extend(["PCI-DSS Req 4.2", "RBI 2026 Para 140"])

            if not has_email_gap and not caa_present:
                finding_id = "DNS-CAA-MISSING"
                title = "Missing DNS CAA Record (Unrestricted Certificate Issuance)"
                sev = "MEDIUM"
            else:
                finding_id = "DNS-EMAIL-TRUST"
                title = f"Passive Email/DNS Trust Gap (DMARC: {dmarc_policy}, SPF: {spf_policy}, CAA: {'present' if caa_present else 'missing'})"
                sev = "HIGH" if (not dmarc_present or not spf_present) else "MEDIUM"

            normalized.append(
                {
                    "finding_id": finding_id,
                    "asset": target_domain,
                    "title": title,
                    "base_cvss": "N/A",
                    "epss_score": None,
                    "epss_percentile": None,
                    "in_cisa_kev": False,
                    "adjusted_severity": sev,
                    "violated_controls": controls,
                    "rationale": "; ".join(email_issues[:3]),
                    "remediation": ". ".join(remediation_steps) + "." if remediation_steps else "Review DNS trust records.",
                }
            )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    normalized = normalize_findings_list(normalized)
    normalized.sort(
        key=lambda f: (
            sev_rank.get(f["adjusted_severity"], 4),
            0 if f.get("in_cisa_kev") else 1,
            -(float(f["epss_score"]) if f.get("epss_score") is not None else 0.0),
        )
    )
    return normalized


def _cap_list_with_summary(items: List[Any], limit: int) -> List[str]:
    """Caps long InternetDB lists (e.g., CDN hostnames/CPEs) to protect TPM & PDF layout."""
    cleaned = [str(x) for x in (items or []) if x is not None and str(x).strip()]
    if len(cleaned) <= limit:
        return cleaned
    remaining = len(cleaned) - limit
    return cleaned[:limit] + [f"... (+{remaining} more)"]


def vuln_compliance_agent_node(state: AgentState) -> Dict[str, Any]:
    """
    Vulnerability & Compliance Analyst: Enriches top CVEs via CISA KEV + EPSS + NVD/OSV,
    maps technical findings to BFSI regulatory controls using strict JSON Mode,
    reconciles deterministic high-risk signals, and computes RiskMetrics.
    """
    logs = list(state.get("execution_log", []))
    providers = list(state.get("llm_provider_log", []))
    errors = list(state.get("errors", []))
    infra_map = state.get("infrastructure_map", {})
    email_posture = state.get("email_dns_posture", {})
    dangling_cnames = state.get("dangling_cnames", [])
    expired_certs = state.get("expired_certificates", [])

    all_cves: List[str] = []
    infra_highlights: Dict[str, Any] = {}
    for ip, info in infra_map.items():
        all_cves.extend(info.get("vulns", []))
        infra_highlights[ip] = {
            "hostnames": _cap_list_with_summary(info.get("hostnames", []), 6),
            "ports": info.get("ports", []),
            "cpes": _cap_list_with_summary(info.get("cpes", []), 8),
            "bfsi_port_alerts": info.get("bfsi_port_alerts", []),
            "supply_chain_cpes": info.get("supply_chain_cpes", []),
            "raw_cve_count": len(info.get("vulns", [])),
        }

    enriched_bundle: Dict[str, Any] = {
        "total_cves_received": 0,
        "cisa_kev_matches_total": 0,
        "cisa_kev_ids": [],
        "high_epss_count": 0,
        "high_epss_cves": [],
        "enriched_top_cves": [],
    }
    if all_cves:
        enriched_bundle = json.loads(enrich_and_prioritize_cves.invoke({"cve_ids": all_cves}))

    compliance_kb = load_bfsi_compliance_kb.invoke({})

    evidence_payload = {
        "target_domain": state["target_domain"],
        "target_asn": state.get("target_asn", "Unknown"),
        "email_dns_posture": email_posture,
        "dangling_cnames": dangling_cnames,
        "expired_certificates_sample": expired_certs[:5],
        "infrastructure_highlights": infra_highlights,
        "cisa_kev_and_epss_summary": {
            "total_unique_cves": enriched_bundle.get("total_cves_received", 0),
            "cisa_kev_matches_total": enriched_bundle.get("cisa_kev_matches_total", 0),
            "cisa_kev_ids": enriched_bundle.get("cisa_kev_ids", []),
            "high_epss_count": enriched_bundle.get("high_epss_count", 0),
        },
        "enriched_top_cves": enriched_bundle.get("enriched_top_cves", []),
    }

    messages = [
        SystemMessage(
            content=(
                "You are a Principal BFSI Vulnerability & Compliance Analyst. "
                "Using ONLY the evidence provided and the BFSI Compliance Knowledge Base below, "
                "produce a prioritized Compliance Risk Register wrapped inside a strict JSON object "
                'with a single top-level key "findings": {"findings": [ ... ]}.\n\n'
                "Include ALL relevant signals:\n"
                "1) Every enriched CVE (applying PCI-DSS 6.3 >30d / EPSS >=50% and DORA Art. 11 KEV modifiers)\n"
                "2) Infrastructure & Certificate findings (exposed ports, 3rd-party appliances, expired certs)\n"
                "3) Email/DNS trust posture gaps (missing/weak DMARC, SPF, CAA) & dangling CNAME takeovers\n\n"
                'Each object inside "findings" MUST contain exactly these keys:\n'
                '  "finding_id" (CVE ID or concise ID like "PORT-22" or "DNS-EMAIL-TRUST"),\n'
                '  "asset" (IP or subdomain),\n'
                '  "title" (short technical title),\n'
                '  "base_cvss" (string score or "N/A"),\n'
                '  "in_cisa_kev" (boolean true/false),\n'
                '  "adjusted_severity" ("CRITICAL", "HIGH", "MEDIUM", or "LOW"),\n'
                '  "violated_controls" (list of exact framework controls, e.g. ["PCI-DSS Req 6.3", "DORA Art. 11"]),\n'
                '  "rationale" (1-2 sentences citing evidence and severity modifier),\n'
                '  "remediation" (concrete defensive action)\n\n'
                "Respond ONLY with valid JSON. Escape all quotes properly.\n\n"
                f"=== BFSI COMPLIANCE KNOWLEDGE BASE ===\n{compliance_kb}"
            )
        ),
        HumanMessage(content=json.dumps(evidence_payload, separators=(",", ":"))),
    ]

    raw_findings: List[Dict[str, Any]] = []
    try:
        raw_resp, provider_used, warns = invoke_llm_with_failover(
            messages, tier="reasoning", temperature=0.1, json_mode=True
        )
        providers.append(f"Vulnerability & Compliance Analyst -> {provider_used}")
        errors.extend(warns)
        parsed = _extract_json_object(raw_resp)
        raw_list = parsed.get("findings", [])
        if isinstance(raw_list, list) and raw_list:
            raw_findings = raw_list
        else:
            raise ValueError("JSON object missing non-empty 'findings' array.")
    except Exception as e:
        errors.append(f"Compliance JSON parsing fallback: {str(e)[:140]}")

    enriched_top_cves = enriched_bundle.get("enriched_top_cves", [])
    findings = _reconcile_findings(
        llm_findings=raw_findings,
        target_domain=state["target_domain"],
        infra_map=infra_map,
        enriched_cves=enriched_top_cves,
        expired_certificates=expired_certs,
        email_dns_posture=email_posture,
        dangling_cnames=dangling_cnames,
    )

    risk_metrics = compute_bfsi_risk_metrics(
        infrastructure_map=infra_map,
        enriched_cves=enriched_top_cves,
        cve_findings=findings,
        expired_certificates=expired_certs,
        email_dns_posture=email_posture,
        dangling_cnames=dangling_cnames,
    )

    logs.append(
        f"[VULN] Enriched {len(enriched_top_cves)} priority CVEs "
        f"({enriched_bundle.get('cisa_kev_matches_total', 0)} CISA KEV hits, "
        f"{enriched_bundle.get('high_epss_count', 0)} high-EPSS), reconciled {len(findings)} findings "
        f"-> Risk Score {risk_metrics['risk_score']}/100 (Grade {risk_metrics['risk_grade']})."
    )

    return {
        "enriched_cves": enriched_top_cves,
        "cve_findings": findings,
        "risk_metrics": risk_metrics,
        "execution_log": logs,
        "llm_provider_log": providers,
        "errors": errors,
    }


def _is_complete_report(text: str) -> bool:
    """Validates that an LLM-synthesized report is non-truncated and has core sections."""
    t = (text or "").strip()
    return len(t) >= 600 and "## 1." in t and "## 4." in t


def _build_deterministic_report(ctx: Dict[str, Any]) -> str:
    """Deterministic fallback Markdown report when all LLM providers fail or truncate."""
    rm = ctx.get("deterministic_risk_metrics", {})
    kev = ctx.get("exact_kev_and_epss_metrics", {})
    ep = ctx.get("email_dns_posture", {})
    cnames = ctx.get("dangling_cnames", [])
    subs = ctx.get("discovered_subdomains", [])
    sub_ip_map = ctx.get("subdomain_ip_map", {}) or {}
    unresolved_subs = ctx.get("unresolved_subdomains", []) or []
    ips = ctx.get("resolved_ips", [])
    infra = ctx.get("infrastructure_summary", {})
    findings = ctx.get("compliance_risk_register", [])

    lines = [
        "# FinRecon-Swarm: Autonomous BFSI Risk Report",
        f"**Target Entity:** {ctx['target_domain']}  ",
        f"**Assessment Date:** {ctx['report_date']}  ",
        f"**Deterministic Risk Score:** {rm.get('risk_score', 0)}/100 (Grade {rm.get('risk_grade', 'A')} - {rm.get('risk_label', 'Low Exposure')})",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        (
            f"Passive reconnaissance of {ctx['target_domain']} ({ctx.get('target_asn', 'Unknown')}) "
            f"yielded an External Risk Score of **{rm.get('risk_score', 0)}/100 (Grade {rm.get('risk_grade', 'A')})**. "
            f"Telemetry identified {len(subs)} subdomain(s), {len(ips)} IP(s), {rm.get('exposed_ports_count', 0)} exposed port(s), "
            f"**{kev.get('cisa_kev_hit_count', 0)} CISA KEV** active exploitation hit(s), and "
            f"{kev.get('high_epss_count', 0)} high-EPSS (>=50%) CVE(s)."
        ),
        "",
        "## 2. Financial Asset & Email/DNS Trust Inventory",
        "| Resolved Subdomain | Exact Resolved IP(s) |",
        "|---|---|",
    ]
    for sub, mapped_ips in sub_ip_map.items():
        lines.append(f"| {sub} | {', '.join(mapped_ips)} |")
    if not sub_ip_map:
        lines.append(f"| {ctx['target_domain']} | {', '.join(ips) if ips else 'None'} |")
    if unresolved_subs:
        lines.extend([
            "",
            "**Unresolved / Historical CT Records (No Active DNS A Record):** " + ", ".join(unresolved_subs[:20]),
        ])
    lines.extend([
        "",
        f"- **SPF Policy:** {ep.get('spf_policy', 'missing')}",
        f"- **DMARC Policy:** {ep.get('dmarc_policy', 'missing')}",
        f"- **CAA Configured:** {'Yes' if ep.get('caa_present') else 'No'}",
        f"- **Dangling CNAMEs:** {len(cnames)}",
        "",
        "## 3. Exposed Attack Surface",
        "| IP Address | Hostnames | Open Ports | BFSI Alerts |",
        "|---|---|---|---|",
    ])
    for ip, info in infra.items():
        ports_s = ", ".join(str(p) for p in info.get("ports", [])) or "None"
        hosts_s = ", ".join(info.get("hostnames", [])) or "N/A"
        alerts_s = "; ".join(info.get("bfsi_port_alerts", [])) or "None"
        lines.append(f"| {ip} | {hosts_s} | {ports_s} | {alerts_s} |")
    lines.extend([
        "",
        "## 4. Compliance Risk Register (PCI-DSS, DORA, NYDFS, GLBA & OWASP API)",
        "| Finding ID | Asset | Severity | CVSS | EPSS | KEV | Violated Controls | Remediation |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for f in findings:
        epss_v = f.get("epss_score")
        epss_s = f"{float(epss_v) * 100:.1f}%" if epss_v is not None else "N/A"
        ctrls = ", ".join(f.get("violated_controls", []))
        lines.append(
            f"| {f.get('finding_id')} | {f.get('asset')} | {f.get('adjusted_severity')} | "
            f"{f.get('base_cvss', 'N/A')} | {epss_s} | {'YES' if f.get('in_cisa_kev') else 'No'} | "
            f"{ctrls} | {f.get('remediation', '')} |"
        )
    lines.extend([
        "",
        "## 5. Strategic Remediation Roadmap (30/60/90-Day)",
        "| Timeline | Action Items | Success Metric |",
        "|---|---|---|",
        "| Day 0-30 | Patch CISA KEV CVEs; restrict exposed admin/DB ports behind VPN+MFA; publish SPF/DMARC. | Zero KEV CVEs and enforced DMARC/MFA. |",
        "| Day 31-60 | Upgrade remaining high-EPSS services; enforce strict HTTPS & CAA records. | Clean passive TLS/DNS posture. |",
        "| Day 61-90 | Automate continuous CT-log, KEV/EPSS, and compliance drift monitoring. | Sustained Grade A/B posture. |",
    ])
    return "\n".join(lines) + "\n"


def report_synthesizer_node(
    state: AgentState, config: Optional[RunnableConfig] = None
) -> Dict[str, Any]:
    """
    Report Synthesizer Agent: Generates CISO-ready BFSI Markdown report grounded in
    deterministic RiskMetrics, persists .md and JSON scan history when enabled.
    """
    logs = list(state.get("execution_log", []))
    providers = list(state.get("llm_provider_log", []))
    errors = list(state.get("errors", []))

    configurable = (config or {}).get("configurable", {})
    save_artifacts = bool(configurable.get("save_artifacts", True))
    save_history = bool(configurable.get("save_history", True))

    template_path = BASE_DIR / "report_template.md"
    report_template = (
        template_path.read_text(encoding="utf-8-sig")
        if template_path.exists()
        else "# FinRecon-Swarm: Autonomous BFSI Risk Report"
    )
    current_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    infra_map = state.get("infrastructure_map", {})
    enriched_cves = state.get("enriched_cves", [])
    findings = state.get("cve_findings", [])
    email_posture = state.get("email_dns_posture", {})
    dangling_cnames = state.get("dangling_cnames", [])
    expired_certs = state.get("expired_certificates", [])

    risk_metrics = state.get("risk_metrics") or compute_bfsi_risk_metrics(
        infrastructure_map=infra_map,
        enriched_cves=enriched_cves,
        cve_findings=findings,
        expired_certificates=expired_certs,
        email_dns_posture=email_posture,
        dangling_cnames=dangling_cnames,
    )

    compact_infra = {
        ip: {
            "hostnames": _cap_list_with_summary(info.get("hostnames", []), 6),
            "ports": info.get("ports", []),
            "cpes": _cap_list_with_summary(info.get("cpes", []), 8),
            "bfsi_port_alerts": info.get("bfsi_port_alerts", []),
            "supply_chain_cpes": info.get("supply_chain_cpes", []),
            "total_cves_detected": len(info.get("vulns", [])),
        }
        for ip, info in infra_map.items()
    }

    kev_hits = [c.get("cve_id") for c in enriched_cves if c.get("in_cisa_kev")]
    subdomains = state.get("discovered_subdomains", []) or []
    subdomain_ip_map = state.get("subdomain_ip_map", {}) or {}
    unresolved_subdomains = [s for s in subdomains if s not in subdomain_ip_map]

    report_context = {
        "target_domain": state["target_domain"],
        "report_date": current_date,
        "target_asn": state.get("target_asn", "Unknown"),
        "asn_details": state.get("asn_details", {}),
        "deterministic_risk_metrics": risk_metrics,
        "discovered_subdomains": subdomains,
        "resolved_ips": state.get("resolved_ips", []),
        "subdomain_ip_map": subdomain_ip_map,
        "unresolved_subdomains": unresolved_subdomains,
        "email_dns_posture": email_posture,
        "dangling_cnames": dangling_cnames,
        "expired_certificates_sample": expired_certs[:5],
        "infrastructure_summary": compact_infra,
        "exact_kev_and_epss_metrics": {
            "cisa_kev_hit_count": len(kev_hits),
            "cisa_kev_cve_ids": kev_hits,
            "enriched_cve_count": len(enriched_cves),
            "high_epss_count": risk_metrics.get("high_epss_count", 0),
        },
        "compliance_risk_register": findings,
        "passive_methodology_note": (
            "100% passive reconnaissance via Certificate Transparency, DNS/DoH, BGP/ASN, "
            "Shodan InternetDB, CISA KEV, FIRST.org EPSS, and NVD API 2.0. Zero active exploitation performed."
        ),
    }

    messages = [
        SystemMessage(
            content=(
                "You are a Principal Cybersecurity Architect writing an executive, CISO-ready "
                "BFSI External Attack Surface & Regulatory Risk Report. Follow the exact section "
                "structure of the provided Markdown template, replacing all placeholders with rich, "
                "accurate data from the JSON telemetry.\n\n"
                "Strict Accuracy & Formatting Requirements:\n"
                "- Use standard ASCII hyphens (-) and spaces instead of special Unicode dashes.\n"
                "- NEVER use HTML tags like <br> inside Markdown tables; separate items with semicolons or commas instead.\n"
                "- Cite the EXACT numbers from `deterministic_risk_metrics` (risk_score, risk_grade, severity_counts) "
                "and `exact_kev_and_epss_metrics.cisa_kev_hit_count`.\n"
                "- Use `report_date` verbatim for Assessment Date.\n"
                "- In Section 2, ONLY map subdomains present in `subdomain_ip_map` to their exact IPv4 addresses; list `unresolved_subdomains` separately as Unresolved / Historical CT Records (never guess IPs).\n"
                "- Include EPSS 30-day exploitation probability (%) in the Compliance Risk Register table when available.\n"
                "- Include passive Email/DNS Trust Posture (SPF, DMARC, MX, CAA, Dangling CNAMEs) in Section 2.\n"
                "- Include every item from `compliance_risk_register` in Section 4.\n"
                "- Never fabricate CVEs, IPs, counts, or services not present in the JSON input.\n\n"
                f"=== REPORT TEMPLATE ===\n{report_template}"
            )
        ),
        HumanMessage(content=json.dumps(report_context, separators=(",", ":"))),
    ]

    try:
        raw_report_md, provider_used, warns = invoke_llm_with_failover(
            messages, tier="reasoning", temperature=0.2, validator=_is_complete_report
        )
        report_md = sanitize_report_markdown(raw_report_md, expected_date=current_date)
        providers.append(f"Report Synthesizer -> {provider_used}")
        errors.extend(warns)
    except Exception as e:
        err_msg = f"Report LLM fallback triggered ({str(e)[:120]}) - generated deterministic BFSI report."
        errors.append(err_msg)
        logger.warning(err_msg)
        providers.append("Report Synthesizer -> Deterministic Fallback")
        report_md = sanitize_report_markdown(
            _build_deterministic_report(report_context), expected_date=current_date
        )

    if save_artifacts:
        reports_dir = BASE_DIR / "reports"
        reports_dir.mkdir(exist_ok=True)
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", state["target_domain"])
        output_file = reports_dir / f"{safe_name}_bfsi_report.md"
        output_file.write_text(report_md, encoding="utf-8")
        logs.append(
            f"[REPORT] Synthesized executive BFSI report ({len(report_md)} chars) -> saved to reports/{output_file.name}."
        )
    else:
        logs.append(f"[REPORT] Synthesized executive BFSI report ({len(report_md)} chars).")

    snapshot_path_str = ""
    if save_history:
        merged_for_snapshot = dict(state)
        merged_for_snapshot.update(
            {
                "risk_metrics": risk_metrics,
                "final_markdown_report": report_md,
                "execution_log": logs,
                "llm_provider_log": providers,
                "errors": errors,
            }
        )
        snap_path = save_scan_snapshot(merged_for_snapshot)
        snapshot_path_str = str(snap_path)
        logs.append(f"[HISTORY] Saved scan snapshot -> {snap_path.name}.")

    return {
        "risk_metrics": risk_metrics,
        "final_markdown_report": report_md,
        "snapshot_path": snapshot_path_str,
        "execution_log": logs,
        "llm_provider_log": providers,
        "errors": errors,
    }
