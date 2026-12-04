# state_schema.py
import re
from typing import Any, Dict, List, Literal, Optional, TypedDict
from pydantic import BaseModel, Field, field_validator


SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def canonicalize_control_name(raw_control: str) -> str:
    """Normalizes regulatory control strings so equivalent citations merge cleanly."""
    text = re.sub(r"\s+", " ", str(raw_control or "").strip())
    if not text:
        return ""

    low = text.lower()

    # PCI-DSS variants -> PCI-DSS Req X.Y
    m_pci = re.search(r"pci[\s-]*dss(?:\s*v?\d+(?:\.\d+)?)?\s*(?:req(?:uirement)?\.?)?\s*(\d+\.\d+)", low)
    if m_pci:
        return f"PCI-DSS Req {m_pci.group(1)}"

    # DORA variants -> DORA Art. N
    m_dora = re.search(r"dora\s*(?:art(?:icle)?\.?)?\s*(\d+)", low)
    if m_dora:
        return f"DORA Art. {m_dora.group(1)}"

    # NYDFS variants -> NYDFS Sec 500.N
    m_nydfs = re.search(r"nydfs\s*(?:23\s*nycrr\s*part\s*500\s*)?(?:sec(?:tion)?\.?|part)?\s*(500\.\d+)", low)
    if m_nydfs:
        return f"NYDFS Sec {m_nydfs.group(1)}"
    if "nydfs" in low and "500" in low:
        return "NYDFS Part 500"

    # RBI 2026 variants -> RBI 2026 Para(s) ...
    if "rbi" in low:
        if "104" in low and "105" in low:
            return "RBI 2026 Paras 104/105/110"
        if "151" in low:
            return "RBI 2026 Paras 151-155"
        if "175" in low or "190" in low or "daksh" in low:
            return "RBI 2026 Paras 175-190"
        m_rbi_single = re.search(r"para(?:graph)?s?\.?\s*(\d+)", low)
        if m_rbi_single:
            return f"RBI 2026 Para {m_rbi_single.group(1)}"

    # CERT-In variants
    if "cert-in" in low or "cert in" in low:
        return "CERT-In 2022 Directions"

    # GLBA variants
    if "glba" in low:
        return "GLBA Safeguards"

    # OWASP API Top 10
    m_owasp = re.search(r"(api\d+:2023)", low)
    if m_owasp:
        return f"OWASP {m_owasp.group(1).upper()}"

    return text


class EmailDnsPosture(BaseModel):
    """Passive DNS/email trust posture for BFSI anti-spoofing compliance."""

    domain: str
    mx_records: List[str] = Field(default_factory=list)
    spf_present: bool = False
    spf_record: str = ""
    spf_policy: str = "missing"  # strict (-all), softfail (~all), neutral (?all), permissive (+all), missing
    dmarc_present: bool = False
    dmarc_record: str = ""
    dmarc_policy: str = "missing"  # reject, quarantine, none, missing
    caa_present: bool = False
    caa_records: List[str] = Field(default_factory=list)
    issues: List[str] = Field(default_factory=list)


class DanglingCnameRecord(BaseModel):
    """Passively identified CNAME whose target fails DNS resolution."""

    subdomain: str
    cname_target: str
    reason: str = "Target does not resolve (NXDOMAIN / no A or AAAA)"


class EnrichedCve(BaseModel):
    """Normalized CVE enrichment record combining CISA KEV, EPSS, NVD, and OSV."""

    cve_id: str
    cvss_score: str = "N/A"
    severity: str = "UNKNOWN"
    published_date: str = "Unknown"
    older_than_30_days_pci_6_3: bool = False
    in_cisa_kev: bool = False
    known_ransomware_dora_11: bool = False
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    description: str = "Details unavailable."
    source: str = "None"

    @field_validator("cvss_score", mode="before")
    @classmethod
    def _coerce_cvss(cls, v: Any) -> str:
        if v is None or v == "":
            return "N/A"
        return str(v)


class ComplianceFinding(BaseModel):
    """Validated BFSI compliance risk register item."""

    finding_id: str = "UNSPECIFIED"
    asset: str = "target"
    title: str = "Security observation"
    base_cvss: str = "N/A"
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    in_cisa_kev: bool = False
    adjusted_severity: SeverityLevel = "MEDIUM"
    violated_controls: List[str] = Field(default_factory=list)
    rationale: str = "Derived from passive reconnaissance telemetry."
    remediation: str = "Review exposed configuration and apply compensating controls."

    @field_validator("adjusted_severity", mode="before")
    @classmethod
    def _normalize_severity(cls, v: Any) -> SeverityLevel:
        text = str(v or "MEDIUM").strip().upper()
        if text in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            return text  # type: ignore[return-value]
        if "CRIT" in text:
            return "CRITICAL"
        if "HIGH" in text:
            return "HIGH"
        if "LOW" in text or "INFO" in text:
            return "LOW"
        return "MEDIUM"

    @field_validator("base_cvss", mode="before")
    @classmethod
    def _coerce_base_cvss(cls, v: Any) -> str:
        if v is None or v == "":
            return "N/A"
        return str(v)

    @field_validator("violated_controls", mode="before")
    @classmethod
    def _normalize_controls(cls, v: Any) -> List[str]:
        if isinstance(v, list):
            raw_items = [str(x).strip() for x in v if str(x).strip()]
        elif isinstance(v, str) and v.strip():
            raw_items = [part.strip() for part in v.split(",") if part.strip()]
        else:
            raw_items = []

        deduped: List[str] = []
        for item in raw_items:
            canon = canonicalize_control_name(item)
            if canon and canon not in deduped:
                deduped.append(canon)
        return deduped


class RiskMetrics(BaseModel):
    """Deterministic BFSI external risk score and telemetry counts."""

    risk_score: int = 0
    risk_grade: Literal["A", "B", "C", "D", "F"] = "A"
    risk_label: str = "Low Exposure"
    severity_counts: Dict[str, int] = Field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )
    framework_counts: Dict[str, int] = Field(default_factory=dict)
    kev_hits: int = 0
    high_epss_count: int = 0
    exposed_ports_count: int = 0
    sensitive_port_alerts_count: int = 0
    expired_certs_count: int = 0
    dangling_cnames_count: int = 0
    email_posture_gaps_count: int = 0
    score_breakdown: List[str] = Field(default_factory=list)


class ScanHistorySnapshot(BaseModel):
    """Serializable assessment snapshot for batch scanning & Streamlit history."""

    schema_version: str = "2.0"
    target_domain: str
    scanned_at_utc: str
    target_asn: str = "Unknown"
    asn_details: Dict[str, Any] = Field(default_factory=dict)
    discovered_subdomains: List[str] = Field(default_factory=list)
    resolved_ips: List[str] = Field(default_factory=list)
    subdomain_ip_map: Dict[str, List[str]] = Field(default_factory=dict)
    expired_certificates: List[Dict[str, Any]] = Field(default_factory=list)
    email_dns_posture: Dict[str, Any] = Field(default_factory=dict)
    dangling_cnames: List[Dict[str, Any]] = Field(default_factory=list)
    infrastructure_map: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    enriched_cves: List[Dict[str, Any]] = Field(default_factory=list)
    cve_findings: List[Dict[str, Any]] = Field(default_factory=list)
    risk_metrics: Dict[str, Any] = Field(default_factory=dict)
    final_markdown_report: str = ""
    execution_log: List[str] = Field(default_factory=list)
    llm_provider_log: List[str] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)


def normalize_findings_list(raw_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Validates and normalizes raw finding dicts via ComplianceFinding."""
    normalized: List[Dict[str, Any]] = []
    for item in raw_findings or []:
        if not isinstance(item, dict):
            continue
        validated = ComplianceFinding.model_validate(item)
        normalized.append(validated.model_dump())
    return normalized


class AgentState(TypedDict):
    """Global state dictionary shared across all LangGraph nodes."""

    target_domain: str
    target_asn: str

    # OSINT Mapper Data
    discovered_subdomains: List[str]
    resolved_ips: List[str]
    subdomain_ip_map: Dict[str, List[str]]
    expired_certificates: List[Dict[str, Any]]
    asn_details: Dict[str, Any]
    email_dns_posture: Dict[str, Any]
    dangling_cnames: List[Dict[str, Any]]

    # Infrastructure Profiler Data (IP -> ports, CPEs, CVEs, BFSI port alerts, supply chain CPEs)
    infrastructure_map: Dict[str, Dict[str, Any]]

    # Vulnerability & Compliance Analyst Data
    enriched_cves: List[Dict[str, Any]]
    cve_findings: List[Dict[str, Any]]
    risk_metrics: Dict[str, Any]

    # Final Report Output & Persistence
    final_markdown_report: str
    snapshot_path: str

    # Orchestration, Observability & Failover Tracking
    next_node: str
    execution_log: List[str]
    llm_provider_log: List[str]
    errors: List[str]
