# utils/history.py
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from state_schema import ScanHistorySnapshot

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_HISTORY_DIR = BASE_DIR / "reports" / "history"


def save_scan_snapshot(
    state: Dict[str, Any], history_dir: Optional[Path] = None
) -> Path:
    """
    Persists a validated JSON scan snapshot to reports/history/ for auditability,
    Streamlit history reload, and programmatic batch scanning.
    """
    target_dir = history_dir or DEFAULT_HISTORY_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    target_domain = str(state.get("target_domain", "unknown"))
    safe_slug = re.sub(r"[^a-zA-Z0-9._-]", "_", target_domain)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%d_%H%M%S")

    snapshot = ScanHistorySnapshot(
        target_domain=target_domain,
        scanned_at_utc=now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        target_asn=str(state.get("target_asn", "Unknown")),
        asn_details=state.get("asn_details", {}) or {},
        discovered_subdomains=state.get("discovered_subdomains", []) or [],
        resolved_ips=state.get("resolved_ips", []) or [],
        subdomain_ip_map=state.get("subdomain_ip_map", {}) or {},
        expired_certificates=state.get("expired_certificates", []) or [],
        email_dns_posture=state.get("email_dns_posture", {}) or {},
        dangling_cnames=state.get("dangling_cnames", []) or [],
        infrastructure_map=state.get("infrastructure_map", {}) or {},
        enriched_cves=state.get("enriched_cves", []) or [],
        cve_findings=state.get("cve_findings", []) or [],
        risk_metrics=state.get("risk_metrics", {}) or {},
        final_markdown_report=str(state.get("final_markdown_report", "")),
        execution_log=state.get("execution_log", []) or [],
        llm_provider_log=state.get("llm_provider_log", []) or [],
        errors=state.get("errors", []) or [],
    )

    out_path = target_dir / f"{safe_slug}_{stamp}.json"
    out_path.write_text(
        json.dumps(snapshot.model_dump(), indent=2),
        encoding="utf-8",
    )
    return out_path


def list_scan_snapshots(history_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Lists saved JSON scan snapshots sorted newest first."""
    target_dir = history_dir or DEFAULT_HISTORY_DIR
    if not target_dir.exists():
        return []

    entries: List[Dict[str, Any]] = []
    for path in sorted(target_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            metrics = raw.get("risk_metrics", {}) or {}
            entries.append(
                {
                    "path": str(path),
                    "filename": path.name,
                    "target_domain": raw.get("target_domain", path.stem),
                    "scanned_at_utc": raw.get("scanned_at_utc", "Unknown"),
                    "risk_score": metrics.get("risk_score", 0),
                    "risk_grade": metrics.get("risk_grade", "A"),
                }
            )
        except Exception:
            continue
    return entries


def load_scan_snapshot(snapshot_path: str | Path) -> Dict[str, Any]:
    """Loads and validates a saved ScanHistorySnapshot JSON file."""
    path = Path(snapshot_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    validated = ScanHistorySnapshot.model_validate(raw)
    data = validated.model_dump()
    data["snapshot_path"] = str(path)
    return data
