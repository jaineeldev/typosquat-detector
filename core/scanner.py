"""
Orchestrates permutation generation + per-candidate checks, and aggregates
the results into a risk score / tier.

Risk model (0-100 points, additive signals):

    registered                     +10   it exists at all
    DNS A record (hosted)          +20   something is actually served
    DNS MX record (accepts mail)   +25   strongest phishing signal - lookalike
                                          domains with mail infra are commonly
                                          used for credential-harvest follow-up
    valid HTTPS certificate        +10   invested in looking legitimate
    live HTTP(S) content           +10   page is actually reachable
    content similarity >= 80       +25   near-identical clone of the real site
    content similarity 60-79       +15
    content similarity 40-59       +5
    parked-domain markers detected -20   likely just a parking page, not a
                                          live phishing kit (floored at 0)

Tiers: critical >=70, high >=45, medium >=20, low >=1, none (unregistered) 0.
"""

from __future__ import annotations

import concurrent.futures
import threading
from dataclasses import asdict, dataclass, field
from typing import Optional

from . import checks
from .permutations import Candidate, generate_permutations


@dataclass
class ScanResult:
    domain: str
    technique: str
    registered: bool = False
    whois_created: Optional[str] = None
    whois_registrar: Optional[str] = None
    dns_a: list[str] = field(default_factory=list)
    dns_mx: list[str] = field(default_factory=list)
    has_ssl: bool = False
    ssl_valid: bool = False
    ssl_issuer: Optional[str] = None
    live: bool = False
    status_code: Optional[int] = None
    page_title: Optional[str] = None
    content_similarity: float = 0.0
    parked: bool = False
    risk_score: int = 0
    risk_tier: str = "none"
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


def _score(result: ScanResult) -> tuple[int, str]:
    if not result.registered:
        return 0, "none"

    score = 10
    if result.dns_a:
        score += 20
    if result.dns_mx:
        score += 25
    if result.ssl_valid:
        score += 10
    if result.live:
        score += 10

    if result.content_similarity >= 80:
        score += 25
    elif result.content_similarity >= 60:
        score += 15
    elif result.content_similarity >= 40:
        score += 5

    if result.parked:
        score -= 20

    score = max(0, min(100, score))

    if score >= 70:
        tier = "critical"
    elif score >= 45:
        tier = "high"
    elif score >= 20:
        tier = "medium"
    else:
        tier = "low"

    return score, tier


def _check_candidate(
    candidate: Candidate,
    reference_title: str,
    reference_text: str,
    whois_throttle: checks.Throttle,
    whois_lock: threading.Lock,
    dns_throttle: checks.Throttle,
    dns_lock: threading.Lock,
) -> ScanResult:
    result = ScanResult(domain=candidate.domain, technique=candidate.technique)

    try:
        with whois_lock:
            whois_throttle.wait()
        w = checks.whois_lookup(candidate.domain)
        result.registered = w.registered
        result.whois_created = w.created
        result.whois_registrar = w.registrar
        if w.error and not w.registered:
            result.error = w.error
    except Exception as e:  # noqa: BLE001
        result.error = str(e)

    # No point running DNS/SSL/content checks on a domain that isn't even
    # registered - it can't be resolving to anything real.
    if not result.registered:
        result.risk_score, result.risk_tier = _score(result)
        return result

    try:
        with dns_lock:
            dns_throttle.wait()
        d = checks.dns_lookup(candidate.domain)
        result.dns_a = d.a_records
        result.dns_mx = d.mx_records
    except Exception as e:  # noqa: BLE001
        result.error = result.error or str(e)

    if result.dns_a:
        try:
            s = checks.ssl_check(candidate.domain)
            result.has_ssl = s.has_ssl
            result.ssl_valid = s.valid
            result.ssl_issuer = s.issuer
        except Exception as e:  # noqa: BLE001
            result.error = result.error or str(e)

        try:
            c = checks.content_similarity(candidate.domain, reference_title, reference_text)
            result.live = c.live
            result.status_code = c.status_code
            result.page_title = c.title
            result.content_similarity = c.similarity
            result.parked = c.parked
        except Exception as e:  # noqa: BLE001
            result.error = result.error or str(e)

    result.risk_score, result.risk_tier = _score(result)
    return result


def _stratified_sample(candidates: list[Candidate], limit: int) -> list[Candidate]:
    """Cap the candidate list to `limit` while keeping every generation
    technique represented, instead of naively truncating the (alphabetically
    sorted) list - which would otherwise silently drop entire techniques
    such as TLD swaps or homoglyphs whenever they sort late."""
    if len(candidates) <= limit:
        return candidates

    by_technique: dict[str, list[Candidate]] = {}
    for c in candidates:
        by_technique.setdefault(c.technique, []).append(c)

    ordered_techniques = sorted(by_technique)
    selected: list[Candidate] = []
    while len(selected) < limit:
        progressed = False
        for technique in ordered_techniques:
            bucket = by_technique[technique]
            if bucket:
                selected.append(bucket.pop(0))
                progressed = True
                if len(selected) == limit:
                    break
        if not progressed:
            break
    return selected


def scan(
    domain: str,
    brand: str = "",
    max_workers: int = 16,
    limit: Optional[int] = None,
    min_interval: float = 0.15,
    progress_callback=None,
) -> list[ScanResult]:
    """Run a full typosquat scan against `domain`.

    `brand` is accepted for API symmetry / future brand-name-based
    permutations (e.g. combosquatting) but the current permutation engine
    only needs the domain itself.
    """
    candidates = generate_permutations(domain)
    if limit is not None:
        candidates = _stratified_sample(candidates, limit)

    reference_title, reference_text = checks.fetch_reference_page(domain)

    whois_throttle = checks.Throttle(min_interval=min_interval)
    whois_lock = threading.Lock()
    dns_throttle = checks.Throttle(min_interval=min_interval)
    dns_lock = threading.Lock()

    results: list[ScanResult] = []
    total = len(candidates)
    completed = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(
                _check_candidate,
                c,
                reference_title,
                reference_text,
                whois_throttle,
                whois_lock,
                dns_throttle,
                dns_lock,
            ): c
            for c in candidates
        }
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
            completed += 1
            if progress_callback:
                progress_callback(completed, total)

    results.sort(key=lambda r: r.risk_score, reverse=True)
    return results
