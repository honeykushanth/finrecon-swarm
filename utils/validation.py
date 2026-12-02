# utils/validation.py
import ipaddress
import re
from typing import Tuple
from urllib.parse import urlparse

# RFC 1035 / 1123 compliant domain label + TLD >= 2 chars
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DISALLOWED_HOSTS = {"localhost", "localhost.localdomain"}


def sanitize_target_domain(raw_input: str) -> str:
    """
    Normalizes and validates a target root domain or hostname for passive recon.
    Strips scheme, credentials, path, query, fragment, port, and trailing dot.
    Raises ValueError on empty, IP-literal, localhost, or malformed domains.
    """
    if not isinstance(raw_input, str):
        raise ValueError("Target domain must be a string.")

    cleaned = raw_input.strip().lower()
    if not cleaned:
        raise ValueError("Target domain cannot be empty.")

    # Parse URL if scheme or path/port is present
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or ""
    else:
        # Strip path/query/fragment first, then port if present
        host = cleaned.split("/")[0].split("?")[0].split("#")[0]
        if "@" in host:
            host = host.split("@")[-1]
        if ":" in host:
            host = host.split(":")[0]

    host = host.strip().strip(".")
    if not host:
        raise ValueError("Target domain is empty after normalization.")

    if len(host) > 253:
        raise ValueError("Target domain exceeds maximum DNS length (253 chars).")

    # Reject raw IP addresses (domain-based passive recon expects a DNS domain)
    try:
        ipaddress.ip_address(host)
        raise ValueError(
            f"'{host}' is an IP address. Enter a domain name (e.g., scanme.nmap.org)."
        )
    except ValueError as exc:
        if "is an IP address" in str(exc):
            raise

    if host in _DISALLOWED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Internal or reserved host '{host}' is not allowed.")

    labels = host.split(".")
    if len(labels) < 2:
        raise ValueError(
            f"'{host}' is not a valid public domain (must include a TLD, e.g., example.com)."
        )

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(
                f"Invalid domain label '{label}' in '{host}'. Use letters, digits, and hyphens only."
            )

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        raise ValueError(f"Invalid top-level domain '.{tld}' in '{host}'.")

    return host


def is_valid_target_domain(raw_input: str) -> Tuple[bool, str]:
    """Returns (True, normalized_domain) or (False, error_message)."""
    try:
        return True, sanitize_target_domain(raw_input)
    except ValueError as exc:
        return False, str(exc)


def is_valid_ipv4(ip_str: str) -> bool:
    """Returns True if ip_str is a valid non-unspecified IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(str(ip_str).strip())
        return not addr.is_unspecified
    except ValueError:
        return False
