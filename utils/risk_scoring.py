# utils/risk_scoring.py
from typing import Any, Dict, List

from state_schema import RiskMetrics

_FRAMEWORK_PATTERNS = (
    ("PCI-DSS v4.0", ("pci-dss", "pci dss", "pci")),
    ("DORA", ("dora",)),
    ("NYDFS Part 500", ("nydfs", "500.")),
    ("GLBA", ("glba", "safeguards")),
    ("OWASP API Top 10", ("owasp", "api1", "api7")),
    ("RBI 2026 & CERT-In", ("rbi", "cert-in", "daksh")),
)


def _grade_from_score(score: int) -> tuple[str, str]:
    if score >= 80:
        return "F", "Critical Exposure"
    if score >= 60:
        return "D", "High Exposure"
    if score >= 40:
        return "C", "Moderate Exposure"
    if score >= 20:
        return "B", "Guarded Exposure"
    return "A", "Low Exposure"


def compute_bfsi_risk_metrics(
    infrastructure_map: Dict[str, Dict[str, Any]],
    enriched_cves: List[Dict[str, Any]],
    cve_findings: List[Dict[str, Any]],
    expired_certificates: List[Dict[str, Any]],
    email_dns_posture: Dict[str, Any],
    dangling_cnames: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Computes a deterministic 0-100 BFSI External Risk Score, A-F Grade,
    and exact telemetry counts from verified passive findings.
    """
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    framework_counts: Dict[str, int] = {name: 0 for name, _ in _FRAMEWORK_PATTERNS}

    for finding in cve_findings or []:
        sev = str(finding.get("adjusted_severity", "MEDIUM")).upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        controls_blob = " ".join(str(c) for c in (finding.get("violated_controls") or [])).lower()
        for fw_name, needles in _FRAMEWORK_PATTERNS:
            if any(needle in controls_blob for needle in needles):
                framework_counts[fw_name] += 1

    kev_hits = sum(1 for c in (enriched_cves or []) if c.get("in_cisa_kev"))
    high_epss_count = sum(
        1
        for c in (enriched_cves or [])
        if c.get("epss_score") is not None and float(c["epss_score"]) >= 0.5
    )

    exposed_ports_count = sum(
        len(info.get("ports", [])) for info in (infrastructure_map or {}).values()
    )
    sensitive_alerts_count = sum(
        len(info.get("bfsi_port_alerts", [])) for info in (infrastructure_map or {}).values()
    )
    expired_certs_count = sum(
        1 for c in (expired_certificates or []) if c.get("resolves_dns", True)
    )
    dangling_cnames_count = len(dangling_cnames or [])
    email_gaps_count = len((email_dns_posture or {}).get("issues", []) or [])

    # Deterministic weighted points (capped at 100)
    kev_pts = min(kev_hits * 20, 40)
    epss_pts = min(high_epss_count * 8, 16)
    crit_pts = min(severity_counts["CRITICAL"] * 10, 25)
    high_pts = min(severity_counts["HIGH"] * 5, 15)
    med_pts = min(severity_counts["MEDIUM"] * 2, 8)
    port_pts = min(sensitive_alerts_count * 5, 15)
    cert_pts = min(expired_certs_count * 4, 8)
    cname_pts = min(dangling_cnames_count * 8, 16)
    email_pts = min(email_gaps_count * 3, 9)

    raw_score = (
        kev_pts + epss_pts + crit_pts + high_pts + med_pts
        + port_pts + cert_pts + cname_pts + email_pts
    )
    risk_score = max(0, min(100, raw_score))
    risk_grade, risk_label = _grade_from_score(risk_score)

    breakdown: List[str] = []
    if kev_pts:
        breakdown.append(f"+{kev_pts} pts: {kev_hits} CISA KEV active exploitation hit(s)")
    if epss_pts:
        breakdown.append(f"+{epss_pts} pts: {high_epss_count} high-EPSS (>=50%) CVE(s)")
    if crit_pts or high_pts or med_pts:
        breakdown.append(
            f"+{crit_pts + high_pts + med_pts} pts: Compliance findings "
            f"({severity_counts['CRITICAL']} CRITICAL, {severity_counts['HIGH']} HIGH, {severity_counts['MEDIUM']} MEDIUM)"
        )
    if port_pts:
        breakdown.append(f"+{port_pts} pts: {sensitive_alerts_count} sensitive BFSI port exposure alert(s)")
    if cname_pts:
        breakdown.append(f"+{cname_pts} pts: {dangling_cnames_count} dangling CNAME takeover risk(s)")
    if cert_pts:
        breakdown.append(f"+{cert_pts} pts: {expired_certs_count} expired SSL/TLS certificate record(s)")
    if email_pts:
        breakdown.append(f"+{email_pts} pts: {email_gaps_count} passive email/DNS trust gap(s)")
    if not breakdown:
        breakdown.append("0 pts: No critical passive exposure signals observed")

    metrics = RiskMetrics(
        risk_score=risk_score,
        risk_grade=risk_grade,  # type: ignore[arg-type]
        risk_label=risk_label,
        severity_counts=severity_counts,
        framework_counts=framework_counts,
        kev_hits=kev_hits,
        high_epss_count=high_epss_count,
        exposed_ports_count=exposed_ports_count,
        sensitive_port_alerts_count=sensitive_alerts_count,
        expired_certs_count=expired_certs_count,
        dangling_cnames_count=dangling_cnames_count,
        email_posture_gaps_count=email_gaps_count,
        score_breakdown=breakdown,
    )
    return metrics.model_dump()
