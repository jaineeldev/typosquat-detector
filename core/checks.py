"""
Per-domain checks used to assess typosquat / phishing risk:

- WHOIS lookup       : is the candidate registered, and since when
- DNS A record       : does it resolve (is something hosted there)
- DNS MX record      : does it accept mail (strong phishing signal - credential
                        harvesting kits are frequently paired with lookalike
                        mail infrastructure for follow-up spear-phishing)
- SSL certificate    : does it serve HTTPS, and is the cert currently valid
- Content similarity : fetch the live page (if any) and fuzzy-compare its
                        title/text against the real domain's page, to
                        distinguish active clones from parked/blank domains

Every check is defensive: unregistered or unreachable domains must never
raise, they just come back with an "inactive" / "unknown" result so the
scanner can keep going.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import dns.resolver
import requests
import whois
from bs4 import BeautifulSoup
from rapidfuzz import fuzz

USER_AGENT = "Mozilla/5.0 (compatible; TyposquatScanner/1.0; +security-research)"
REQUEST_TIMEOUT = 5
DNS_TIMEOUT = 3
WHOIS_TIMEOUT = 5


@dataclass
class WhoisResult:
    registered: bool = False
    created: Optional[str] = None
    registrar: Optional[str] = None
    error: Optional[str] = None


@dataclass
class DnsResult:
    a_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    has_a: bool = False
    has_mx: bool = False


@dataclass
class SslResult:
    has_ssl: bool = False
    valid: bool = False
    issuer: Optional[str] = None
    not_after: Optional[str] = None
    error: Optional[str] = None


@dataclass
class ContentResult:
    live: bool = False
    status_code: Optional[int] = None
    title: Optional[str] = None
    similarity: float = 0.0
    parked: bool = False
    error: Optional[str] = None


_PARKED_MARKERS = (
    "domain is for sale", "buy this domain", "domain parking",
    "this domain may be for sale", "godaddy.com", "future home of",
    "the sponsor of this domain", "namecheap parking",
)


def whois_lookup(domain: str) -> WhoisResult:
    try:
        w = whois.whois(domain, timeout=WHOIS_TIMEOUT)
    except Exception as e:  # noqa: BLE001 - whois raises many/odd exception types
        return WhoisResult(registered=False, error=str(e))

    created = w.creation_date
    if isinstance(created, list):
        created = created[0] if created else None
    registrar = w.registrar if isinstance(w.registrar, str) else (
        w.registrar[0] if w.registrar else None
    )

    # python-whois returns a mostly-empty record for unregistered domains
    # rather than raising, so treat "no domain_name and no creation_date" as
    # unregistered.
    domain_name = w.domain_name
    registered = bool(domain_name) or bool(created)

    return WhoisResult(
        registered=registered,
        created=created.isoformat() if isinstance(created, datetime) else (
            str(created) if created else None
        ),
        registrar=registrar,
    )


def dns_lookup(domain: str) -> DnsResult:
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    a_records: list[str] = []
    mx_records: list[str] = []

    try:
        answers = resolver.resolve(domain, "A")
        a_records = [str(r) for r in answers]
    except Exception:  # noqa: BLE001 - NXDOMAIN, NoAnswer, Timeout, etc.
        pass

    try:
        answers = resolver.resolve(domain, "MX")
        mx_records = [str(r.exchange).rstrip(".") for r in answers]
    except Exception:  # noqa: BLE001
        pass

    return DnsResult(
        a_records=a_records,
        mx_records=mx_records,
        has_a=bool(a_records),
        has_mx=bool(mx_records),
    )


def ssl_check(domain: str) -> SslResult:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
    except Exception as e:  # noqa: BLE001 - refused, timeout, no cert, etc.
        return SslResult(has_ssl=False, error=str(e))

    issuer = None
    not_after = None
    valid = False
    try:
        issuer_parts = dict(x[0] for x in cert.get("issuer", []))
        issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
        not_after_raw = cert.get("notAfter")
        if not_after_raw:
            expiry = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z")
            not_after = expiry.replace(tzinfo=timezone.utc).isoformat()
            valid = expiry.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)
    except Exception:  # noqa: BLE001
        pass

    return SslResult(has_ssl=True, valid=valid, issuer=issuer, not_after=not_after)


def _fetch_page(domain: str) -> tuple[Optional[int], Optional[str], Optional[str]]:
    """Try https then http. Returns (status_code, title, text) or (None, None, None)."""
    for scheme in ("https", "http"):
        try:
            resp = requests.get(
                f"{scheme}://{domain}",
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                allow_redirects=True,
            )
            soup = BeautifulSoup(resp.text, "html.parser")
            title = soup.title.string.strip() if soup.title and soup.title.string else ""
            text = soup.get_text(separator=" ", strip=True)[:5000]
            return resp.status_code, title, text
        except Exception:  # noqa: BLE001
            continue
    return None, None, None


def content_similarity(domain: str, reference_title: str, reference_text: str) -> ContentResult:
    status_code, title, text = _fetch_page(domain)
    if status_code is None:
        return ContentResult(live=False)

    combined = f"{title or ''} {text or ''}".lower()
    parked = any(marker in combined for marker in _PARKED_MARKERS)

    title_score = fuzz.token_sort_ratio(title or "", reference_title or "")
    text_score = fuzz.token_sort_ratio((text or "")[:2000], (reference_text or "")[:2000])
    similarity = round((title_score * 0.4 + text_score * 0.6), 1)

    return ContentResult(
        live=True,
        status_code=status_code,
        title=title,
        similarity=similarity,
        parked=parked,
    )


def fetch_reference_page(domain: str) -> tuple[str, str]:
    """Fetch the legitimate brand domain's title/text to compare candidates against."""
    _, title, text = _fetch_page(domain)
    return title or "", text or ""


class Throttle:
    """Simple minimum-interval throttle shared across sequential lookups of the
    same kind (WHOIS/DNS), so we don't hammer public services."""

    def __init__(self, min_interval: float = 0.3):
        self.min_interval = min_interval
        self._last = 0.0

    def wait(self):
        elapsed = time.monotonic() - self._last
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last = time.monotonic()
