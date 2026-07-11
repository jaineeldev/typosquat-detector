# Typosquat / Phishing Domain Detector

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A small security tool that takes a brand's real domain, generates the
lookalike ("typosquat") domains an attacker would plausibly register, and
checks which of those candidates show real signs of active phishing
infrastructure rather than just being parked or unregistered.

![Web UI screenshot](docs/screenshot.png)

## Quick start

```bash
git clone https://github.com/jaineeldev/typosquat-detector.git
cd typosquat-detector
python -m venv .venv
.venv\Scripts\activate        # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

python cli.py --domain example.com --brand "Example"   # CLI
python api/main.py                                      # or: web UI, opens automatically
```

### Just want to run it? No Python required

Grab the standalone Windows build from the [Releases](https://github.com/jaineeldev/typosquat-detector/releases)
page, download `typosquat-detector.exe`, and double-click it — it starts the
local server and opens the web UI in your browser automatically, no install
or command line needed. (Windows SmartScreen may warn about an unsigned exe
on first run — click "More info" → "Run anyway".)

## Why this matters

Brand impersonation via lookalike domains is one of the cheapest, highest-ROI
attacks available to phishing operators: register `examp1e.com`, stand up a
credential-harvesting clone of the real login page, add mail servers so the
domain can send convincing follow-up phishing email, and wait. Defenders
usually only find out once a customer reports it.

This tool flips that timeline: given a brand's real domain, it enumerates the
domains an attacker would most likely register (typo, keyboard-adjacent,
homoglyph, and TLD variations), then triages them automatically using signals
that correlate with an *active* phishing operation rather than a domain
someone is merely squatting on for resale:

- **Registered** — does the candidate exist at all
- **DNS A record** — is anything actually hosted there
- **DNS MX record** — can it receive mail (a strong signal — phishing kits
  are frequently paired with lookalike mail infrastructure to run
  spear-phishing or business-email-compromise follow-up)
- **SSL certificate** — has the operator invested in making it look legitimate
- **Content similarity** — does the live page actually clone the real
  site's title/text, or is it just a parking page

Combining these into a single risk score lets a security team (or a curious
domain owner) triage hundreds of candidates in minutes and focus takedown /
monitoring effort on the handful that matter.

## Architecture

```
core/
  permutations.py   # pure functions: domain -> list[Candidate]
  checks.py         # per-domain WHOIS / DNS / SSL / content-similarity checks
  scanner.py         # orchestrates permutations + checks, computes risk score/tier
cli.py               # command-line entrypoint (table + --json export)
api/
  main.py            # FastAPI app: POST /api/scan, serves the frontend
  static/index.html  # single-page vanilla HTML/JS/CSS frontend, no build step
```

`core/` has no dependency on either the CLI or the API — both are thin
wrappers around `core.scanner.scan()`. This keeps the detection logic
reusable and independently testable.

### Permutation techniques (`core/permutations.py`)

- **Omission** — drop a character (`exampl.com`)
- **Adjacent-key swap** — transpose two neighboring characters (`examlpe.com`)
- **Insertion** — insert a keyboard-adjacent character (`exampple.com`)
- **Replacement** — swap a character for a QWERTY-adjacent key (`exanple.com`)
- **Homoglyph substitution** — visually similar characters (`examp1e.com`,
  `exarnple.com` via `rn`→`m`)
- **TLD swap** — same name, different suffix (`example.net`, `example.co`, ...)

### Risk scoring (`core/scanner.py`)

Each candidate accumulates points from independent signals (registered, DNS
A/MX records, valid SSL, live content, content similarity to the real site),
with a penalty applied when the page looks like a parking placeholder. The
total maps to a tier:

| Score | Tier |
|---|---|
| 0 (unregistered) | none |
| 1–19 | low |
| 20–44 | medium |
| 45–69 | high |
| 70–100 | critical |

See the docstring in `core/scanner.py` for the exact point breakdown.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## CLI usage

```bash
python cli.py --domain example.com --brand "Example"

# Only show medium risk and above
python cli.py --domain example.com --brand "Example" --min-tier medium

# Export raw results as JSON, cap at 100 candidates, use 16 workers
python cli.py --domain example.com --json results.json --limit 100 --workers 16
```

Output is a table sorted by risk score (highest first), with color-coded
tiers when run in a terminal.

## Web usage

```bash
uvicorn api.main:app --reload
```

Then open http://127.0.0.1:8000 — enter a domain (and optional brand name),
click **Scan**, and results populate in a color-coded, filterable table.
The same process serves both the API (`POST /api/scan`) and the static
frontend, so it deploys as a single service (e.g. one Render web service or
one Vercel Python function running `uvicorn api.main:app`).

### API

```
POST /api/scan
{
  "domain": "example.com",
  "brand": "Example",      // optional, reserved for future use
  "limit": 150              // optional, defaults to a safety cap of 300
}
```

Returns JSON: `{ domain, brand, total_candidates, results: [...] }`, where
each result includes the WHOIS/DNS/SSL/content fields plus `risk_score` and
`risk_tier`.

## Design notes / constraints

- **No paid APIs.** WHOIS uses `python-whois` (parses registry WHOIS
  responses directly), DNS uses `dnspython` against public resolvers, and
  content checks are plain `requests`/`BeautifulSoup` HTTP fetches.
- **Basic throttling.** WHOIS and DNS lookups share a minimum-interval
  throttle across worker threads so a scan doesn't hammer public WHOIS
  servers or resolvers; concurrency is capped (`--workers`, default 8).
- **Graceful degradation.** Every check function catches its own exceptions
  and returns a "not found / unreachable" result rather than raising —
  unregistered or offline candidates never crash a scan, they just score 0.
- **Single deployable service.** The FastAPI app serves both the JSON API
  and the static frontend from one process, so it needs no separate frontend
  build/deploy step.

## Running it with zero setup / building a standalone .exe

`api/main.py` is self-contained: running it starts the server **and**
automatically opens your default browser to the app after ~1.25s, so there's
nothing to type or paste. This works identically whether it's run as a
script or packaged as a `.exe`.

Don't want to build it yourself? Grab the pre-built `typosquat-detector.exe`
from the [Releases](https://github.com/jaineeldev/typosquat-detector/releases)
page instead and skip straight to double-clicking it.

To run it directly from source:

```bash
python api/main.py
```

To build a standalone Windows executable (no Python install required to run
it):

```bash
pip install pyinstaller
pyinstaller --onefile --name typosquat-detector --add-data "api/static;static" api/main.py
```

The resulting `dist\typosquat-detector.exe` is self-contained — double-click
it and the app opens in your browser. `core/` gets bundled automatically
since PyInstaller follows the imports; the `--add-data` flag is required
because the static frontend files aren't Python code and wouldn't otherwise
be picked up. (`api/main.py` already resolves the static directory correctly
whether running from source or from inside a frozen exe.)

## Performance & deployment notes

Every check (WHOIS, DNS, SSL, content fetch) is a real network round trip, so
a scan's wall-clock time scales with the number of candidates checked, not
CPU, and varies with how responsive the WHOIS servers/resolvers you hit
happen to be. As an observed data point: ~60 candidates at 16 concurrent
workers took a few minutes end-to-end in testing; a full unbounded scan
(100-300+ candidates for longer brand names) can take considerably longer.
WHOIS lookups are the main variable cost - some registries respond in
milliseconds, others take the full per-lookup timeout to fail or resolve.

To keep the web UI responsive and avoid tripping reverse-proxy or serverless
request timeouts, `POST /api/scan` defaults to checking 60 candidates,
sampled across every generation technique (so TLD swaps, homoglyphs, etc.
are always represented even when capped) rather than an arbitrary
alphabetical slice. The web UI has a "Max candidates" field (up to 300) if
you want a deeper scan without leaving the browser; for large/offline scans
the CLI is still the better fit since it isn't bound by an HTTP request:

```bash
python cli.py --domain example.com --limit 300 --workers 16 --json full.json
```

This also means the API is best deployed on a platform that allows
long-running HTTP requests (e.g. a Render/Fly/VM web service running
`uvicorn`). Default-timeout serverless platforms (e.g. Vercel's standard
function timeout) are fine for small/default-sized scans but will need an
extended timeout configuration for large ones.

## Limitations

- WHOIS response formats vary by registry; some ccTLDs may not parse cleanly
  and will be reported as "unregistered" when they're actually registered
  but simply unparsed. Treat WHOIS as best-effort corroboration, not ground
  truth.
- Content similarity is a fuzzy text/title comparison, not visual/DOM
  diffing — a clone that reuses different copy (but the same branding
  images/CSS) may score lower than expected.
- This tool is for defensive brand-protection monitoring. It only reads
  public WHOIS/DNS/HTTP data about candidate domains; it does not interact
  with or attempt to access anything behind authentication.

## License

[MIT](LICENSE) — free to use, modify, and distribute with attribution.
