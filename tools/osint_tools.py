# tools/osint_tools.py
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import socket
from typing import Any, Dict, List, Optional, Tuple
import dns.exception
import dns.resolver

from tools.http_client import get_http_session
from utils.logging_config import get_logger
from utils.validation import is_valid_ipv4, sanitize_target_domain

logger = get_logger(__name__)

BFSI_PRIORITY_TOKENS = frozenset({
    "pay", "payment", "payments", "bank", "banking", "portal", "secure",
    "api", "gw", "gateway", "auth", "login", "sso", "vpn", "admin", "card",
    "swift", "vault", "checkout", "mobile", "openbanking", "db", "backup",
    "citrix", "remote", "mail", "webmail",
})


def _tokenize_domain(subdomain: str) -> set[str]:
    """Splits domain labels on '.' and '-' for accurate BFSI token matching."""
    tokens: set[str] = set()
    for label in subdomain.lower().split("."):
        tokens.add(label)
        for part in label.split("-"):
            if part:
                tokens.add(part)
    return tokens


def enumerate_subdomains_crtsh(domain: str, max_results: int = 25) -> Dict[str, Any]:
    """
    Passively enumerates subdomains and flags expired certificates via crt.sh
    Certificate Transparency logs. Sends zero packets to the target.
    """
    clean_domain = sanitize_target_domain(domain)
    url = f"https://crt.sh/?q=%.{clean_domain}&output=json"
    subdomains = set()
    latest_cert_by_sub: Dict[str, Tuple[datetime, str, str]] = {}
    errors: List[str] = []

    try:
        session = get_http_session()
        resp = session.get(url, timeout=25)
        resp.raise_for_status()
        records = resp.json()
        if not isinstance(records, list):
            raise ValueError("Unexpected non-list JSON payload from crt.sh")

        now_utc = datetime.now(timezone.utc).replace(tzinfo=None)

        for entry in records:
            if not isinstance(entry, dict):
                continue
            name_value = str(entry.get("name_value", ""))
            not_after = str(entry.get("not_after", ""))
            exp_dt: Optional[datetime] = None

            if not_after:
                try:
                    exp_dt = datetime.strptime(not_after[:19], "%Y-%m-%dT%H:%M:%S")
                except ValueError:
                    exp_dt = None

            issuer = str(entry.get("issuer_name", "Unknown"))[:80]
            for raw_name in name_value.splitlines():
                clean_name = raw_name.strip().lower().lstrip("*.").rstrip(".")
                if clean_name and (
                    clean_name == clean_domain or clean_name.endswith(f".{clean_domain}")
                ):
                    subdomains.add(clean_name)
                    if exp_dt is not None:
                        prev = latest_cert_by_sub.get(clean_name)
                        if prev is None or exp_dt > prev[0]:
                            latest_cert_by_sub[clean_name] = (exp_dt, not_after[:10], issuer)
    except Exception as e:
        msg = f"crt.sh lookup failed for {clean_domain}: {str(e)}"
        errors.append(msg)
        logger.warning(msg)

    # Always include root domain as a baseline
    subdomains.add(clean_domain)

    def bfsi_priority(sub: str) -> Tuple[int, int, str]:
        tokens = _tokenize_domain(sub)
        has_kw = bool(tokens & BFSI_PRIORITY_TOKENS)
        return (0 if has_kw else 1, len(sub), sub)

    sorted_subs = sorted(subdomains, key=bfsi_priority)[:max_results]
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    expired_certs = [
        {
            "subdomain": sub,
            "expired_on": exp_str,
            "issuer": issuer,
        }
        for sub, (latest_dt, exp_str, issuer) in sorted(latest_cert_by_sub.items())
        if latest_dt <= now_utc
    ][:10]

    return {
        "domain": clean_domain,
        "subdomains": sorted_subs,
        "total_discovered": len(subdomains),
        "expired_certificates_sample": expired_certs,
        "errors": errors,
    }


def _build_resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 3.0
    return resolver


def _resolve_via_doh(domain: str, record_type: str = "A") -> Tuple[List[str], Optional[int]]:
    """
    DNS-over-HTTPS fallback over Port 443 via Google DoH.
    Returns (values, dns_status_code) where status 3 == NXDOMAIN, 0 == NOERROR.
    """
    type_map = {"A": 1, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
    expected_code = type_map.get(record_type.upper())
    try:
        session = get_http_session()
        resp = session.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": record_type.upper()},
            timeout=5,
        )
        if resp.status_code == 200:
            payload = resp.json()
            status = payload.get("Status")
            answers = payload.get("Answer", []) or []
            values = [
                str(a["data"]).strip().strip('"')
                for a in answers
                if "data" in a and (expected_code is None or a.get("type") == expected_code)
            ]
            return values, status
    except Exception:
        pass
    return [], None


def _query_dns_records(name: str, record_type: str) -> Tuple[List[str], bool]:
    """
    Queries DNS records via dnspython -> Google DoH.
    Returns (records, confirmed_nxdomain).
    """
    rtype = record_type.upper()
    resolver = _build_resolver()
    try:
        answers = resolver.resolve(name, rtype)
        records: List[str] = []
        for rdata in answers:
            if rtype == "TXT":
                # Join multi-chunk TXT strings cleanly
                if hasattr(rdata, "strings"):
                    joined = "".join(
                        s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s)
                        for s in rdata.strings
                    )
                    records.append(joined)
                else:
                    records.append(str(rdata).strip('"'))
            elif rtype == "MX":
                records.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
            elif rtype == "CNAME":
                records.append(str(rdata.target).rstrip("."))
            elif rtype == "CAA":
                records.append(str(rdata))
            else:
                records.append(str(rdata))
        return records, False
    except dns.resolver.NXDOMAIN:
        return [], True
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        doh_vals, status = _resolve_via_doh(name, rtype)
        if rtype == "CNAME":
            doh_vals = [v.rstrip(".") for v in doh_vals]
        return doh_vals, (status == 3)
    except Exception:
        doh_vals, status = _resolve_via_doh(name, rtype)
        if rtype == "CNAME":
            doh_vals = [v.rstrip(".") for v in doh_vals]
        return doh_vals, (status == 3)


def _resolve_single_host_a(sub: str) -> Tuple[str, List[str], Optional[str]]:
    """3-tier IPv4 resolver for a single hostname: dnspython -> OS socket -> DoH."""
    resolver = _build_resolver()
    e1_name = ""
    e2_name = ""
    try:
        answers = resolver.resolve(sub, "A")
        ips = [rdata.address for rdata in answers]
        if ips:
            return sub, sorted(set(ips)), None
    except Exception as e1:
        e1_name = type(e1).__name__

    try:
        infos = socket.getaddrinfo(sub, None, socket.AF_INET)
        ips = sorted({info[4][0] for info in infos})
        if ips:
            return sub, ips, None
    except Exception as e2:
        e2_name = type(e2).__name__

    doh_ips, _ = _resolve_via_doh(sub, "A")
    if doh_ips:
        return sub, sorted(set(doh_ips)), None

    return sub, [], f"{sub}: dnspython({e1_name or 'empty'}), socket({e2_name or 'empty'}), DoH(empty)"


def resolve_subdomains_to_ips(subdomains: List[str], max_workers: int = 8) -> Dict[str, Any]:
    """
    Concurrent resilient 3-tier IPv4 resolver:
    1) dnspython -> 2) OS socket resolver -> 3) DNS-over-HTTPS (Google DoH).
    """
    unique_subs = list(dict.fromkeys(s.strip().lower() for s in subdomains if s and s.strip()))
    mapping: Dict[str, List[str]] = {}
    unique_ips = set()
    errors: List[str] = []

    if not unique_subs:
        return {"subdomain_ip_map": {}, "unique_ips": [], "errors": []}

    workers = min(max_workers, len(unique_subs))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_resolve_single_host_a, sub): sub for sub in unique_subs}
        for future in as_completed(futures):
            sub, ips, err = future.result()
            if ips:
                mapping[sub] = ips
                unique_ips.update(ips)
            elif err:
                errors.append(err)

    # Deterministic ordering
    ordered_map = {sub: mapping[sub] for sub in unique_subs if sub in mapping}

    return {
        "subdomain_ip_map": ordered_map,
        "unique_ips": sorted(unique_ips),
        "errors": errors,
    }


def inspect_email_dns_posture(domain: str) -> Dict[str, Any]:
    """
    Passively inspects MX, SPF (TXT), DMARC (_dmarc TXT), and CAA DNS records
    to assess BFSI email spoofing and certificate issuance hygiene.
    """
    clean_domain = sanitize_target_domain(domain)

    mx_records, _ = _query_dns_records(clean_domain, "MX")
    txt_records, _ = _query_dns_records(clean_domain, "TXT")
    dmarc_records, _ = _query_dns_records(f"_dmarc.{clean_domain}", "TXT")
    caa_records, _ = _query_dns_records(clean_domain, "CAA")

    spf_record = next((t for t in txt_records if t.lower().startswith("v=spf1")), "")
    spf_present = bool(spf_record)
    spf_lower = spf_record.lower()
    if not spf_present:
        spf_policy = "missing"
    elif " -all" in spf_lower or spf_lower.endswith("-all"):
        spf_policy = "strict (-all)"
    elif " ~all" in spf_lower or spf_lower.endswith("~all"):
        spf_policy = "softfail (~all)"
    elif " ?all" in spf_lower or spf_lower.endswith("?all"):
        spf_policy = "neutral (?all)"
    elif " +all" in spf_lower or spf_lower.endswith("+all"):
        spf_policy = "permissive (+all)"
    else:
        spf_policy = "custom"

    dmarc_record = next((t for t in dmarc_records if "v=dmarc1" in t.lower()), "")
    dmarc_present = bool(dmarc_record)
    dmarc_lower = dmarc_record.lower().replace(" ", "")
    if not dmarc_present:
        dmarc_policy = "missing"
    elif "p=reject" in dmarc_lower:
        dmarc_policy = "reject"
    elif "p=quarantine" in dmarc_lower:
        dmarc_policy = "quarantine"
    elif "p=none" in dmarc_lower:
        dmarc_policy = "none"
    else:
        dmarc_policy = "custom"

    issues: List[str] = []
    if not dmarc_present:
        issues.append("Missing DMARC record (_dmarc TXT) - domain vulnerable to phishing/spoofing")
    elif dmarc_policy == "none":
        issues.append("Weak DMARC policy (p=none monitor-only) - spoofed emails are not blocked")

    if not spf_present:
        issues.append("Missing SPF record (v=spf1) - unauthorized senders not restricted")
    elif spf_policy in ("permissive (+all)", "neutral (?all)", "softfail (~all)"):
        issues.append(f"Non-strict SPF policy ({spf_policy}) - consider enforcing '-all'")

    if not caa_records:
        issues.append("Missing CAA DNS record - no CA issuance restriction configured")

    return {
        "domain": clean_domain,
        "mx_records": sorted(mx_records),
        "spf_present": spf_present,
        "spf_record": spf_record,
        "spf_policy": spf_policy,
        "dmarc_present": dmarc_present,
        "dmarc_record": dmarc_record,
        "dmarc_policy": dmarc_policy,
        "caa_present": bool(caa_records),
        "caa_records": sorted(caa_records),
        "issues": issues,
    }


def _check_single_dangling_cname(sub: str) -> Optional[Dict[str, str]]:
    """Checks a single subdomain passively for an unresolvable CNAME target."""
    cname_targets, _ = _query_dns_records(sub, "CNAME")
    if not cname_targets:
        return None

    target = cname_targets[0].strip().lower().rstrip(".")
    if not target or target == sub:
        return None

    a_records, a_nx = _query_dns_records(target, "A")
    if a_records:
        return None
    aaaa_records, aaaa_nx = _query_dns_records(target, "AAAA")
    if aaaa_records:
        return None

    # Only flag when DNS positively indicates target absence (NXDOMAIN) or
    # when both A and AAAA lookups return empty after resolving CNAME cleanly.
    if a_nx or aaaa_nx:
        return {
            "subdomain": sub,
            "cname_target": target,
            "reason": "CNAME target returned NXDOMAIN (potential dangling subdomain takeover)",
        }
    return None


def check_dangling_cnames(subdomains: List[str], max_workers: int = 8) -> List[Dict[str, str]]:
    """
    Passively inspects subdomains for CNAME records pointing to NXDOMAIN targets
    (subdomain takeover indicator) without making any HTTP requests to targets.
    """
    unique_subs = list(dict.fromkeys(s.strip().lower() for s in subdomains if s and s.strip()))
    if not unique_subs:
        return []

    findings: List[Dict[str, str]] = []
    workers = min(max_workers, len(unique_subs))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_check_single_dangling_cname, sub) for sub in unique_subs]
        for future in as_completed(futures):
            rec = future.result()
            if rec:
                findings.append(rec)

    return sorted(findings, key=lambda x: x["subdomain"])


def lookup_asn_info(ip: str) -> Dict[str, Any]:
    """
    Passively retrieves ASN and network ownership details via BGPView,
    with automatic failover to ipinfo.io if BGPView is rate-limited.
    """
    if not is_valid_ipv4(ip):
        return {"ip": ip, "asn": "Unknown", "org_name": "Invalid IPv4", "source": "None"}

    session = get_http_session()

    # Primary: BGPView API
    try:
        resp = session.get(f"https://api.bgpview.io/ip/{ip}", timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            prefixes = data.get("prefixes", [])
            if prefixes:
                asn_obj = prefixes[0].get("asn", {})
                return {
                    "ip": ip,
                    "asn": f"AS{asn_obj.get('asn', 'Unknown')}",
                    "org_name": asn_obj.get("description") or asn_obj.get("name", "Unknown"),
                    "prefix": prefixes[0].get("prefix", "Unknown"),
                    "country": asn_obj.get("country_code", "Unknown"),
                    "source": "BGPView",
                }
    except Exception:
        pass

    # Fallback: ipinfo.io (Free public tier, no key needed)
    try:
        resp = session.get(f"https://ipinfo.io/{ip}/json", timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            org_field = data.get("org", "Unknown")
            parts = org_field.split(" ", 1)
            return {
                "ip": ip,
                "asn": parts[0] if parts[0].startswith("AS") else "Unknown",
                "org_name": parts[1] if len(parts) > 1 else org_field,
                "prefix": "N/A",
                "country": data.get("country", "Unknown"),
                "source": "ipinfo.io (Fallback)",
            }
    except Exception as e:
        logger.warning("ASN lookup failed for %s: %s", ip, str(e))
        return {"ip": ip, "asn": "Unknown", "org_name": "Unknown", "error": str(e)}

    return {"ip": ip, "asn": "Unknown", "org_name": "Unknown", "source": "None"}
