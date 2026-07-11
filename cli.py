"""
Command-line entrypoint for the typosquat/phishing domain detector.

Usage:
    python cli.py --domain example.com --brand "Example"
    python cli.py --domain example.com --brand "Example" --json out.json
    python cli.py --domain example.com --brand "Example" --min-tier medium
"""

from __future__ import annotations

import argparse
import json
import sys

from core.scanner import scan

TIER_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

TIER_COLOR = {
    "critical": "\033[1;97;41m",  # white on red
    "high": "\033[1;31m",         # red
    "medium": "\033[1;33m",       # yellow
    "low": "\033[1;36m",          # cyan
    "none": "\033[2;37m",         # dim gray
}
RESET = "\033[0m"


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _fmt_tier(tier: str, color: bool) -> str:
    label = tier.upper().ljust(8)
    if not color:
        return label
    return f"{TIER_COLOR.get(tier, '')}{label}{RESET}"


def print_table(results, min_tier: str, color: bool):
    threshold = TIER_ORDER.get(min_tier, 0)
    rows = [r for r in results if TIER_ORDER.get(r.risk_tier, 0) >= threshold]

    if not rows:
        print("No candidates met the minimum risk tier.")
        return

    headers = ["TIER", "SCORE", "DOMAIN", "TECHNIQUE", "REGISTERED", "DNS", "MX", "SSL", "SIMILARITY"]
    widths = [8, 5, 32, 14, 10, 5, 5, 5, 10]

    header_line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    print(header_line)
    print("-" * len(header_line))

    for r in rows:
        tier_str = _fmt_tier(r.risk_tier, color)
        line = "  ".join([
            tier_str,
            str(r.risk_score).ljust(5),
            r.domain.ljust(32)[:32],
            r.technique.ljust(14)[:14],
            ("yes" if r.registered else "no").ljust(10),
            ("yes" if r.dns_a else "no").ljust(5),
            ("yes" if r.dns_mx else "no").ljust(5),
            ("yes" if r.ssl_valid else "no").ljust(5),
            (f"{r.content_similarity:.0f}%" if r.live else "-").ljust(10),
        ])
        print(line)

    print()
    print(f"{len(rows)} candidate(s) shown (of {len(results)} generated).")


def main():
    parser = argparse.ArgumentParser(description="Typosquat / phishing domain detector")
    parser.add_argument("--domain", required=True, help="Target domain, e.g. example.com")
    parser.add_argument("--brand", default="", help="Brand name (reserved for future use)")
    parser.add_argument("--json", metavar="FILE", help="Write raw JSON results to FILE")
    parser.add_argument("--limit", type=int, default=None, help="Cap number of candidates checked")
    parser.add_argument("--workers", type=int, default=16, help="Concurrent check workers (default 16)")
    parser.add_argument(
        "--min-tier", choices=list(TIER_ORDER), default="none",
        help="Only show results at or above this risk tier (default: none = show all)",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable colored tier output")
    args = parser.parse_args()

    def progress(done, total):
        print(f"\rChecking candidates... {done}/{total}", end="", file=sys.stderr, flush=True)

    print(f"Generating typosquat permutations for '{args.domain}'...", file=sys.stderr)
    results = scan(
        args.domain,
        brand=args.brand,
        max_workers=args.workers,
        limit=args.limit,
        progress_callback=progress,
    )
    print(file=sys.stderr)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump([r.to_dict() for r in results], f, indent=2)
        print(f"Wrote {len(results)} results to {args.json}")

    print_table(results, args.min_tier, color=(not args.no_color and _supports_color()))


if __name__ == "__main__":
    main()
