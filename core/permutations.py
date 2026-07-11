"""
Typosquat domain permutation generator.

Given a target domain (e.g. "example.com"), generates candidate domains a
typosquatter might register, using the standard techniques:

- character omission      (exampl.com)
- adjacent-key swap        (examlpe.com)
- character insertion      (exampple.com)
- character replacement    (exanple.com, adjacent QWERTY key)
- common TLD swap          (example.net, example.co, ...)
- homoglyph substitution   (examp1e.com, exarnple.com)
"""

from __future__ import annotations

from dataclasses import dataclass

import tldextract

# QWERTY physical-adjacency map, used for both swap and replacement techniques.
_ADJACENT_KEYS = {
    "a": "qwsz",
    "b": "vghn",
    "c": "xdfv",
    "d": "sefcx",
    "e": "wsdr",
    "f": "drtgvc",
    "g": "ftyhbv",
    "h": "gyujnb",
    "i": "ujko",
    "j": "huikmn",
    "k": "jiolm",
    "l": "kop",
    "m": "njk",
    "n": "bhjm",
    "o": "iklp",
    "p": "ol",
    "q": "wa",
    "r": "edft",
    "s": "awedxz",
    "t": "rfgy",
    "u": "yhji",
    "v": "cfgb",
    "w": "qase",
    "x": "zsdc",
    "y": "tghu",
    "z": "asx",
}

# Homoglyph substitution table: character -> list of visually similar replacements.
_HOMOGLYPHS = {
    "o": ["0"],
    "0": ["o"],
    "l": ["1", "i"],
    "1": ["l", "i"],
    "i": ["1", "l"],
    "e": ["3"],
    "3": ["e"],
    "a": ["4", "@"],
    "s": ["5", "$"],
    "5": ["s"],
    "g": ["9"],
    "9": ["g"],
    "b": ["8"],
    "8": ["b"],
    "m": ["rn"],
    "vv": ["w"],
    "w": ["vv"],
    "d": ["cl"],
    "cl": ["d"],
}

# Common TLDs to try when swapping the suffix of the original domain.
_COMMON_TLDS = [
    "com", "net", "org", "co", "io", "info", "biz", "us",
    "co.uk", "online", "site", "xyz", "top", "shop", "app",
]


@dataclass(frozen=True)
class Candidate:
    domain: str          # full candidate domain, e.g. "examp1e.com"
    technique: str        # which generation technique produced it


def _split(domain: str) -> tuple[str, str, str]:
    """Split a domain into (subdomain, sld, suffix) using tldextract."""
    ext = tldextract.extract(domain)
    return ext.subdomain, ext.domain, ext.suffix


def _omissions(sld: str) -> set[str]:
    return {sld[:i] + sld[i + 1:] for i in range(len(sld)) if len(sld) > 1}


def _adjacent_swaps(sld: str) -> set[str]:
    out = set()
    for i in range(len(sld) - 1):
        chars = list(sld)
        chars[i], chars[i + 1] = chars[i + 1], chars[i]
        out.add("".join(chars))
    return out


def _insertions(sld: str) -> set[str]:
    out = set()
    for i in range(len(sld) + 1):
        left, right = sld[i - 1] if i > 0 else None, sld[i] if i < len(sld) else None
        neighbor_pool = set()
        if left and left in _ADJACENT_KEYS:
            neighbor_pool.update(_ADJACENT_KEYS[left])
        if right and right in _ADJACENT_KEYS:
            neighbor_pool.update(_ADJACENT_KEYS[right])
        for ch in neighbor_pool:
            out.add(sld[:i] + ch + sld[i:])
    return out


def _replacements(sld: str) -> set[str]:
    out = set()
    for i, ch in enumerate(sld):
        for rep in _ADJACENT_KEYS.get(ch, ""):
            out.add(sld[:i] + rep + sld[i + 1:])
    return out


def _homoglyphs(sld: str) -> set[str]:
    out = set()
    # single-character substitutions
    for i, ch in enumerate(sld):
        for rep in _HOMOGLYPHS.get(ch, []):
            out.add(sld[:i] + rep + sld[i + 1:])
    # multi-character substitutions (e.g. "rn" -> "m", "m" -> "rn")
    for token, reps in _HOMOGLYPHS.items():
        if len(token) > 1 and token in sld:
            for rep in reps:
                out.add(sld.replace(token, rep))
    return out


def _tld_swaps(sld: str, suffix: str) -> set[str]:
    return {f"{sld}.{tld}" for tld in _COMMON_TLDS if tld != suffix}


def generate_permutations(domain: str) -> list[Candidate]:
    """Generate the full set of typosquat candidates for a domain.

    Returns a de-duplicated list of Candidate(domain, technique), excluding
    the original domain itself.
    """
    domain = domain.strip().lower().rstrip(".")
    subdomain, sld, suffix = _split(domain)
    if not sld or not suffix:
        raise ValueError(f"Could not parse a valid domain from '{domain}'")

    original = f"{sld}.{suffix}"
    seen: dict[str, str] = {}

    def add(variants: set[str], technique: str, full_suffix: str = suffix):
        for v in variants:
            if not v:
                continue
            full = f"{v}.{full_suffix}"
            if full != original and full not in seen:
                seen[full] = technique

    add(_omissions(sld), "omission")
    add(_adjacent_swaps(sld), "adjacent_swap")
    add(_insertions(sld), "insertion")
    add(_replacements(sld), "replacement")
    add(_homoglyphs(sld), "homoglyph")

    for full in _tld_swaps(sld, suffix):
        if full != original and full not in seen:
            seen[full] = "tld_swap"

    return [Candidate(domain=d, technique=t) for d, t in sorted(seen.items())]
