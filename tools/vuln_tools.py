# tools/vuln_tools.py
from datetime import datetime, timezone
import re
import threading
import time
from typing import Any, Dict, List, Optional

from tools.http_client import get_http_session
from utils.logging_config import get_logger

logger = get_logger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API_URL = "https://api.osv.dev/v1/vulns"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_KEV_LOCK = threading.Lock()
_KEV_CACHE: Optional[Dict[str, Dict[str, Any]]] = None


def load_cisa_kev_catalog(force_refresh: bool = False) -> Dict[str, Dict[str, Any]]:
    """
    Fetches and caches CISA's Known Exploited Vulnerabilities (KEV) catalog.
    Thread-safe and never caches transient fetch failures as an empty catalog.
    """
    global _KEV_CACHE
    with _KEV_LOCK:
        if _KEV_CACHE is not None and not force_refresh:
            return _KEV_CACHE

        kev_map: Dict[str, Dict[str, Any]] = {}
        try:
            session = get_http_session()
            resp = session.get(CISA_KEV_URL, timeout=15)
            resp.raise_for_status()
            for item in resp.json().get("vulnerabilities", []):
                cve_id = item.get("cveID")
                if cve_id:
                    kev_map[cve_id.upper()] = {
                        "vendor_project": item.get("vendorProject", "Unknown"),
                        "product": item.get("product", "Unknown"),
                        "vulnerability_name": item.get("vulnerabilityName", ""),
                        "date_added": item.get("dateAdded", ""),
                        "known_ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
                    }
            if kev_map:
                _KEV_CACHE = kev_map
            return kev_map
        except Exception as e:
            logger.warning("Failed to fetch CISA KEV catalog: %s", str(e))
            return _KEV_CACHE or {}


def _chunk_cves_for_epss(
    cve_ids: List[str], max_batch_size: int = 50, max_query_chars: int = 1600
) -> List[List[str]]:
    """
    Splits CVE IDs into chunks bounded by both `max_batch_size` (50) and URL query length
    (< 1,600 chars) so FIRST.org EPSS requests always stay well below its 2,000-char limit.
    """
    chunks: List[List[str]] = []
    current_batch: List[str] = []
    current_len = 0

    for cve in cve_ids:
        added_len = len(cve) + (1 if current_batch else 0)  # comma separator
        if current_batch and (
            len(current_batch) >= max_batch_size or current_len + added_len > max_query_chars
        ):
            chunks.append(current_batch)
            current_batch = [cve]
            current_len = len(cve)
        else:
            current_batch.append(cve)
            current_len += added_len

    if current_batch:
        chunks.append(current_batch)
    return chunks


def fetch_epss_scores(cve_ids: List[str]) -> Dict[str, Dict[str, float]]:
    """
    Batch-queries the free FIRST.org EPSS API for 30-day exploitation probability
    and percentile. Handles 130+ CVEs cleanly via URL-safe chunking.
    """
    valid_cves = [
        c.strip().upper()
        for c in dict.fromkeys(cve_ids)
        if c and _CVE_PATTERN.match(c.strip())
    ]
    if not valid_cves:
        return {}

    epss_map: Dict[str, Dict[str, float]] = {}
    session = get_http_session()

    for chunk in _chunk_cves_for_epss(valid_cves):
        try:
            resp = session.get(
                EPSS_API_URL,
                params={"cve": ",".join(chunk)},
                timeout=12,
            )
            if resp.status_code == 200:
                for entry in resp.json().get("data", []):
                    cve_key = str(entry.get("cve", "")).upper()
                    if not cve_key:
                        continue
                    try:
                        score = round(float(entry.get("epss", 0.0)), 4)
                        pct = round(float(entry.get("percentile", 0.0)) * 100.0, 2)
                        epss_map[cve_key] = {
                            "epss_score": score,
                            "epss_percentile": pct,
                        }
                    except (TypeError, ValueError):
                        continue
        except Exception as e:
            logger.warning("FIRST.org EPSS batch lookup failed: %s", str(e))

    return epss_map


def _lookup_cve_osv(cve_id: str) -> Optional[Dict[str, Any]]:
    """Fallback CVE lookup via OSV.dev (free, high rate limit)."""
    try:
        session = get_http_session()
        resp = session.get(f"{OSV_API_URL}/{cve_id}", timeout=8)
        if resp.status_code == 200:
            data = resp.json()
            published = str(data.get("published", ""))[:10]
            summary = data.get("summary") or data.get("details", "No description available.")
            return {
                "cve_id": cve_id,
                "cvss_score": "N/A",
                "severity": "UNKNOWN",
                "published_date": published or "Unknown",
                "description": str(summary)[:280],
                "source": "OSV.dev (Fallback)",
            }
    except Exception:
        pass
    return None


def lookup_cve_details(
    cve_id: str, epss_map: Optional[Dict[str, Dict[str, float]]] = None
) -> Dict[str, Any]:
    """
    Queries NVD API 2.0 for CVSS score, severity, published date, and description.
    Combines CISA KEV status, FIRST.org EPSS probability, and PCI-DSS Req 6.3 (>30d),
    with automatic fallback to OSV.dev if NVD is rate-limited.
    """
    norm_id = cve_id.strip().upper()
    kev_catalog = load_cisa_kev_catalog()
    kev_hit = kev_catalog.get(norm_id)

    if epss_map is None:
        epss_map = fetch_epss_scores([norm_id])
    epss_entry = epss_map.get(norm_id, {})

    result: Dict[str, Any] = {
        "cve_id": norm_id,
        "cvss_score": "N/A",
        "severity": "UNKNOWN",
        "published_date": "Unknown",
        "older_than_30_days_pci_6_3": False,
        "in_cisa_kev": bool(kev_hit),
        "known_ransomware_dora_11": (
            kev_hit.get("known_ransomware") == "Known" if kev_hit else False
        ),
        "epss_score": epss_entry.get("epss_score"),
        "epss_percentile": epss_entry.get("epss_percentile"),
        "description": "Details unavailable.",
        "source": "None",
    }

    # Primary: NVD API 2.0
    try:
        session = get_http_session()
        resp = session.get(NVD_API_URL, params={"cveId": norm_id}, timeout=10)
        if resp.status_code == 200:
            vulns = resp.json().get("vulnerabilities", [])
            if vulns:
                cve_obj = vulns[0].get("cve", {})
                published = str(cve_obj.get("published", ""))[:10]

                descriptions = cve_obj.get("descriptions", [])
                desc_text = next(
                    (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                    "No English description.",
                )

                metrics = cve_obj.get("metrics", {})
                cvss_score: Any = "N/A"
                severity = "UNKNOWN"

                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if key in metrics and metrics[key]:
                        metric_entry = metrics[key][0]
                        cvss_data = metric_entry.get("cvssData", {})
                        cvss_score = cvss_data.get("baseScore", "N/A")
                        severity = (
                            cvss_data.get("baseSeverity")
                            or metric_entry.get("baseSeverity")
                            or "UNKNOWN"
                        )
                        break

                result.update(
                    {
                        "cvss_score": str(cvss_score),
                        "severity": str(severity).upper(),
                        "published_date": published or "Unknown",
                        "description": str(desc_text)[:280],
                        "source": "NVD API 2.0",
                    }
                )
    except Exception as e:
        logger.warning("NVD lookup failed for %s: %s", norm_id, str(e))

    # Fallback: OSV.dev if NVD returned nothing or throttled
    if result["source"] == "None":
        osv_data = _lookup_cve_osv(norm_id)
        if osv_data:
            result.update(osv_data)

    # Calculate PCI-DSS Req 6.3 (>30 days since publication)
    if result["published_date"] and result["published_date"] != "Unknown":
        try:
            pub_dt = datetime.strptime(result["published_date"], "%Y-%m-%d").replace(
                tzinfo=timezone.utc
            )
            age_days = (datetime.now(timezone.utc) - pub_dt).days
            result["older_than_30_days_pci_6_3"] = age_days > 30
        except ValueError:
            pass

    return result


def prioritize_and_enrich_cves(cve_list: List[str], max_enrich: int = 5) -> Dict[str, Any]:
    """
    Deduplicates and prioritizes CVEs by:
      1) Presence in CISA KEV (actively exploited in the wild)
      2) Highest FIRST.org EPSS 30-day exploitation probability
      3) Newest CVE year first
    Enriches the top `max_enrich` CVEs to protect free-tier NVD and Groq token budgets.
    """
    unique_cves = [
        c.strip().upper()
        for c in dict.fromkeys(cve_list or [])
        if c and _CVE_PATTERN.match(c.strip())
    ]
    if not unique_cves:
        return {
            "total_cves_received": 0,
            "cisa_kev_matches_total": 0,
            "cisa_kev_ids": [],
            "high_epss_count": 0,
            "high_epss_cves": [],
            "enriched_top_cves": [],
        }

    kev_catalog = load_cisa_kev_catalog()
    epss_map = fetch_epss_scores(unique_cves)

    def sort_key(cve_id: str) -> tuple:
        in_kev = 0 if cve_id in kev_catalog else 1
        epss_val = float(epss_map.get(cve_id, {}).get("epss_score") or 0.0)
        try:
            parts = cve_id.split("-")
            year = -int(parts[1])
            num = -int(parts[2])
        except Exception:
            year, num = 0, 0
        return (in_kev, -round(epss_val, 4), year, num)

    prioritized = sorted(unique_cves, key=sort_key)
    selected = prioritized[:max_enrich]

    enriched: List[Dict[str, Any]] = []
    for idx, cve_id in enumerate(selected):
        enriched.append(lookup_cve_details(cve_id, epss_map=epss_map))
        # Respect NVD public rate limit cleanly between calls
        if idx < len(selected) - 1:
            time.sleep(0.65)

    kev_matches = [c for c in prioritized if c in kev_catalog]
    high_epss_cves = [
        {
            "cve_id": c,
            "epss_score": epss_map[c]["epss_score"],
            "epss_percentile": epss_map[c]["epss_percentile"],
        }
        for c in prioritized
        if c in epss_map and epss_map[c]["epss_score"] >= 0.5
    ]

    return {
        "total_cves_received": len(unique_cves),
        "cisa_kev_matches_total": len(kev_matches),
        "cisa_kev_ids": kev_matches[:15],
        "high_epss_count": len(high_epss_cves),
        "high_epss_cves": high_epss_cves[:15],
        "enriched_top_cves": enriched,
    }
