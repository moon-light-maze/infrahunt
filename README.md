# infrahunt

Seed-and-pivot attacker-infrastructure hunting on **open-source and free-tier data only**, for
defensive threat intelligence. Take a published threat report, extract and triage its indicators,
pivot outward through public databases (never touching the target by default), corroborate with
independent signals, and review a decaying evidence graph in a local browser dashboard.

Everything is user-triggered — no daemons, no scheduled scans. Free-tier quotas are enforced by a
ledger: exhausted budgets skip and are reported, never silently exceeded.

## Pipeline

```
infrahunt sources pull            # fetch today's reports from curated technical feeds (quality-gated)
  — or —
infrahunt report add <url|file>   # ingest a specific report (the user-trigger input path)

infrahunt extract <report-id>     # deterministic candidate extraction with false-positive hints
/triage-iocs <report-id>          # in Claude Code: judgment pass — roles, attribution, keep/drop/hold + rationale
infrahunt seeds load <report-id>  # validate the seed file, write seeds into the graph

infrahunt run --report <id>       # multi-hop pivot loop (passive; add --active for local fingerprinting)
infrahunt serve                   # dashboard at http://127.0.0.1:8787
infrahunt export stix|csv|json    # publishable findings only (never ambiguous / third-party victims)
```

Other commands: `infrahunt reports`, `status`, `providers`, `burns`,
`hypothesis list|backtest|precision`, `sources sync-aliases` (MISP Galaxy actor/family aliases),
`seeds schema`.

## Setup

```
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
cp .env.example .env              # add whichever free API keys you have (all optional)
.venv/bin/infrahunt sources sync-aliases
.venv/bin/python -m pytest       # 14 tests, no network
```

Keyless providers (crt.sh, Shodan InternetDB, Mnemonic pDNS, RDAP, Team Cymru, RIPEstat,
Wayback CDX, ORKL) carry the loop with zero accounts. Free keys add depth: VirusTotal, OTX,
Censys, Netlas, urlscan.io, Validin, SecurityTrails, GreyNoise, abuse.ch ThreatFox.
Budgets and cache TTLs live in `config/providers.yaml` — verify limits against each provider's
current terms.

## How it decides

- **Triage before pivoting.** Extraction is deterministic; the *judgment* (is this the C2 or the
  researcher's email?) is a Claude Code skill that writes a validated seed file with a rationale
  per indicator.
- **Two independent signals** before anything becomes an edge (fingerprint + hosting, favicon +
  cert lineage, …). One signal is a held lead, retested every run. Hosting/aggregator signals
  never corroborate alone; hits on shared CDN/hyperscaler space are discounted.
- **Scanner/benign filtering first** (GreyNoise if keyed, static scanner ranges, vendor/reference
  allow-lists, shared-platform suffixes) — excluded nodes stay in the graph with the reason.
- **Confidence is computed, never stored**: sensor weight × corroboration bonus × per-claim-type
  half-life decay. Faded nodes retire; a retired node reappearing is flagged as reactivated
  pre-positioned infrastructure.
- **Ownership gates publishing**: attacker_controlled / operator_artifact export;
  compromised_third_party (victim relays) and ambiguous never leave the dashboard.
- **Hypotheses are saved generators** (YAML in `hypotheses/`, versioned) with measured precision
  and archive-only backtesting before they run forward. A hypothesis that stops hitting while its
  actor stays visible opens a **burn**: the rotation is dated and the stable attributes of held
  nodes become the suggested next hypothesis.

## Layout

```
config/feeds.yaml         curated technical threat-intel sources (edit freely)
config/providers.yaml     provider budgets, keys, cache TTLs
config/benign/            scanner ranges, shared ASNs, allow-lists
config/signatures/        C2-framework default artifacts (populate from community lists)
hypotheses/               analyst-authored generator YAMLs
.claude/skills/triage-iocs/  the Claude Code triage skill
infrahunt/                the package: sources, extract, seeds, providers, workers,
                          filter, graph, hypotheses, feedback, runner, dashboard, cli
data/                     SQLite DB, report texts, candidates, seeds (gitignored)
```

`data/` currently contains a synthetic smoke-test report (`dedbac5c880c`) — delete the `data/`
directory for a clean start.

## Scope and ethics

Passive by default: pivots query third-party databases, not the target; `--active` (off by
default) enables low-volume local fingerprinting of already-discovered candidates only and labels
that evidence `local_active`. Behavioral/beacon analysis, SaaS-egress monitoring and client
JA4 fingerprinting need a network vantage this tool doesn't have; the Methods page documents
them as out of scope with pointers (RITA/Zeek, LOLC2). All of this is for defensive threat
hunting, threat intelligence, and security research.
