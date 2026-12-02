# state_schema.py
from typing import Any, Dict, List, Literal, Optional, TypedDict
from pydantic import BaseModel, Field, field_validator


SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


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
            return [str(x).strip() for x in v if str(x).strip()]
        if isinstance(v, str) and v.strip():
            return [part.strip() for part in v.split(",") if part.strip()]
        return []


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
