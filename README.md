# NPN Cybersecurity Hackathon — Problem Statement 4
## Risk Prioritization & Deduplication

> **Note to Claude Code:** This README is the single source of truth for the project. **Any time code, schema, architecture, dependencies, setup steps, or team ownership changes, update this README in the same commit/response — do not wait to be asked.** If you add a new dependency, a new parser, a new API, a new folder, or change the schema, reflect it here immediately. Treat this file as living documentation, not a one-time write.

---

## 1. Problem Statement

SOC and vulnerability-management teams receive overlapping, unprioritized findings from multiple scanners and cannot tell which are genuinely exploitable right now.

**Build a pipeline that:**
1. Ingests raw findings from 2–3+ open-source vulnerability scanners
2. Strips out duplicate and noisy alerts (cross-scanner deduplication)
3. Enriches each finding with public threat intelligence (CISA KEV, NVD/CVSS, FIRST.org EPSS)
4. Produces a ranked, ticket-ready action list — so teams fix what is genuinely exploitable first, instead of drowning in scanner output

**Who we're building for:**
- SOC analysts drowning in duplicate, unprioritized scanner alerts
- Vulnerability-management leads who need a defensible, ranked list — not raw dumps
- DevSecOps engineers who need findings routed as tickets with owners and SLAs

**Win condition:** the most honest, quantified, defensible story in the room — a real, reproducible before/after noise-reduction number beats a flashy but unproven AI claim.

---

## 2. Core Approach

We are **not** building a smarter scanner — we are building the **correlation and prioritization layer** that sits on top of scanners teams already run.

Core bet: real, industry-standard exploit-likelihood data (**CISA KEV + EPSS**) beats raw CVSS severity for deciding what to fix first. A defensible before/after noise-reduction number is more convincing to judges (and a real SOC) than an unproven AI claim.

**Deliberate scope choices:**
- Use scikit-learn TF-IDF + cosine similarity for fuzzy cross-scanner dedup only — small and explainable, not a buzzword LLM wrapper
- Pull real data from CISA KEV, NVD CVE API 2.0, and FIRST.org EPSS — nothing fabricated
- Deliberately **not** building a custom ML exploit-prediction model — EPSS already is the industry-standard version of that

---

## 3. System Architecture / Pipeline Flow

```
RAW SCANNER OUTPUT
  → INGEST/PARSE (Member 1)
  → NORMALIZE (into finding_schema.json contract)
  → DEDUPLICATE — exact + fuzzy (Member 2)
  → ENRICH — KEV + CVSS + EPSS + asset criticality (Member 3)
  → SCORE (0–100) (Member 4)
  → RANK (Member 4)
  → AUTO-TICKET — owner + SLA (Member 5)
  → DASHBOARD — ranked list + before/after metric (Member 6)
```

**Components:**
- **Frontend:** React/Streamlit dashboard — ranked findings, drill-down evidence, before/after chart
- **Backend:** Python + FastAPI, one service per pipeline stage, orchestrated end to end
- **Database:** Postgres/SQLite — normalized findings table + threat-intel cache table
- **Security:** JWT auth + RBAC (analyst/admin), XXE-safe schema validation on uploads, full audit log
- **External APIs:** CISA KEV feed, NVD CVE API 2.0, FIRST.org EPSS API, GitHub Issues (DefectDojo as stretch)

---

## 4. Technology Stack

| Technology | Reason |
|---|---|
| Python + FastAPI | Fast REST endpoints; async calls to KEV/NVD/EPSS concurrently |
| Postgres / SQLite | Relational joins across findings ↔ threat-intel are the core operation |
| Pandas | Fast normalization/enrichment/scoring under time pressure |
| CISA KEV, NVD, EPSS | Free, real, industry-standard exploit-likelihood data |
| scikit-learn (TF-IDF/cosine) | Small, explainable NLP for fuzzy dedup only |
| GitHub Issues API | Realistic ticketing with far less setup risk than self-hosting DefectDojo |
| Scanners | OWASP ZAP, Nuclei, OpenVAS (Greenbone), Nmap |
| defusedxml | XXE-safe XML parsing for ZAP/Nmap/OpenVAS output — mandatory per §10, never stdlib `xml.etree.ElementTree` |
| jsonschema | Validates parser output against `schema/finding_schema.json` before it enters the pipeline |
| beautifulsoup4 | Strips HTML from ZAP's `desc`/`solution` fields (see §7) |
| pytest | Test runner for all module test suites |

`requirements.txt` currently covers `ingest/` (Member 1's scope); other members append their own dependencies to the same file as their modules land.

---

## 5. Team Structure (8 Members)

| # | Role | Primary Deliverable | Must Be Able to Explain |
|---|---|---|---|
| 1 | **Ingestion & Parsing Lead** | Parsers for ZAP/Nuclei/OpenVAS/Nmap → normalized schema; input validation | Schema design; XXE risk in untrusted XML |
| 2 | Deduplication Engine Lead | Exact + TF-IDF fuzzy dedup; threshold tuning vs. labeled pairs | Why threshold was chosen; false-merge risk |
| 3 | Threat Intel Enrichment Lead | CISA KEV + NVD CVSS + EPSS integration, caching layer | CVSS vs. EPSS vs. KEV; graceful degradation |
| 4 | Scoring & Integration Lead (Architecture Owner) | Composite risk formula; end-to-end orchestration | Full data flow; scoring weights; edge cases |
| 5 | Ticketing & Response Lead | Auto-ticket creation (GitHub Issues) with owner + SLA | SLA/owner logic; least-privilege API access |
| 6 | Dashboard/Frontend Lead | Ranked list UI, drill-down evidence, before/after chart | How the noise-reduction metric is computed |
| 7 | Security & Auth Lead | JWT/RBAC, audit logging, pipeline-wide input hardening | The tool's own threat model and attack surface |
| 8 | Metrics & Test Data Lead | Labeled dataset (DVWA/Juice Shop scans), precision/noise metrics | How ground truth was established; its limits |

Member 4 naturally becomes the integration/architecture owner because scoring is the point where every other module's output converges.

---

## 6. Repository Structure

```
npn-risk-prioritization/
│
├── README.md                          # THIS FILE — keep current at all times
├── .env.example                       # NVD_API_KEY, GITHUB_TOKEN, DB_URL, JWT_SECRET (never commit real .env)
├── .gitignore
├── requirements.txt                   # or pyproject.toml
├── docker-compose.yml                 # optional: spins up Postgres + API together for the demo
│
├── schema/
│   └── finding_schema.json            # THE contract — locked Day 1, everyone codes against this
│
├── ingest/                            # Member 1 — Ingestion & Parsing Lead
│   ├── __init__.py
│   ├── parsers/
│   │   ├── zap_parser.py
│   │   ├── nuclei_parser.py
│   │   ├── openvas_parser.py
│   │   └── nmap_parser.py
│   ├── validators.py                  # schema validation, XXE-safe XML handling
│   └── tests/
│       └── test_parsers.py
│
├── dedupe/                            # Member 2 — Deduplication Engine Lead
│   ├── __init__.py
│   ├── exact_match.py
│   ├── fuzzy_match.py                 # TF-IDF + cosine similarity
│   ├── config.py                      # similarity threshold, tunable
│   └── tests/
│       └── test_dedupe.py
│
├── enrich/                            # Member 3 — Threat Intel Enrichment Lead
│   ├── __init__.py
│   ├── clients/
│   │   ├── kev_client.py              # CISA KEV feed
│   │   ├── nvd_client.py              # NVD CVSS API
│   │   └── epss_client.py             # FIRST.org EPSS API
│   ├── cache.py                       # local cache + rate-limit/backoff handling
│   └── tests/
│       └── test_enrich.py
│
├── scoring/                           # Member 4 — Scoring & Integration Lead
│   ├── __init__.py
│   ├── formula.py                     # composite score: CVSS + EPSS + KEV + asset criticality
│   ├── edge_cases.py                  # missing CVE, missing CVSS, degraded-mode logic
│   ├── pipeline.py                    # THE orchestrator — chains ingest→dedupe→enrich→score→rank
│   └── tests/
│       └── test_scoring.py
│
├── ticketing/                         # Member 5 — Ticketing & Response Lead
│   ├── __init__.py
│   ├── github_issues_client.py
│   ├── defectdojo_client.py           # stretch/optional
│   ├── sla_owner_logic.py
│   └── tests/
│       └── test_ticketing.py
│
├── dashboard/                         # Member 6 — Dashboard/Frontend Lead
│   ├── package.json                   # if React
│   ├── src/
│   │   ├── components/
│   │   │   ├── RankedFindingsTable.jsx
│   │   │   ├── BeforeAfterChart.jsx
│   │   │   └── FindingDrilldown.jsx
│   │   ├── api/
│   │   │   └── client.js              # calls the FastAPI backend
│   │   └── App.jsx
│   └── public/
│
├── security/                          # Member 7 — Security & Auth Lead
│   ├── __init__.py
│   ├── auth.py                        # JWT auth
│   ├── rbac.py                        # analyst vs admin roles
│   ├── audit_log.py
│   └── tests/
│       └── test_auth.py
│
├── evaluation/                        # Member 8 — Metrics & Test Data Lead
│   ├── fixtures/
│   │   ├── raw_scans/                 # real ZAP/Nuclei/Nmap/OpenVAS output vs DVWA/Juice Shop
│   │   │   ├── zap_output.json
│   │   │   ├── nuclei_output.jsonl        # JSONL, not JSON — one object per line (nuclei -jsonl)
│   │   │   ├── nmap_output.xml
│   │   │   └── openvas_output.xml
│   │   └── labeled_duplicates.csv     # ground truth for dedup precision testing
│   ├── metrics.py                     # noise-reduction %, precision/recall calculations
│   └── methodology.md                 # write-up for judges: how ground truth was built
│
├── api/                               # shared FastAPI app — Member 4 owns, others plug in
│   ├── __init__.py
│   ├── main.py                        # app entrypoint, mounts all routers
│   ├── routers/
│   │   ├── ingest_router.py
│   │   ├── findings_router.py         # serves ranked/scored data to dashboard
│   │   ├── ticketing_router.py
│   │   └── auth_router.py
│   └── db/
│       ├── models.py                  # findings table, threat-intel cache table
│       └── session.py
│
├── demo/
│   ├── cached_kev_epss_responses.json # pre-fetched, so the live demo doesn't depend on network
│   ├── demo_script.md                 # step-by-step run order for the live demo
│   └── run_demo.sh
│
└── docs/
    ├── architecture_diagram.png
    ├── scoring_formula_explained.md   # for the interview, not just the demo
    └── presentation_deck.pptx
```

**Rule:** every member codes against `schema/finding_schema.json`. It is locked as early as possible (Phase 1). Changing it after other members have started requires a heads-up to the whole team, not a silent change.

### Member 2: Deduplication Engine

The deduplication engine in `dedupe/` processes a list of normalized finding dictionaries and returns the deduplicated list without changing the schema contract or inventing a new data model. The public entry point is `deduplicate_findings()` in `dedupe/__init__.py`, which runs exact matching first and then applies a conservative fuzzy pass.

- **Exact matching:** `deduplicate_exact_findings()` keeps the first representative for each stable `finding_id` and drops later rows with the same identifier. This is the primary exact-match identity and preserves one canonical record per duplicate cluster.
- **Fuzzy matching:** `deduplicate_fuzzy_findings()` uses scikit-learn `TfidfVectorizer` plus cosine similarity over a text built from vulnerability-relevant fields such as `title`, `description`, `evidence`, `solution`, and `template_id`, with `cve_id` included as an identity anchor when present.
- **Threshold/configuration:** the fuzzy threshold is centralized in `dedupe/config.py` as `FUZZY_MATCH_THRESHOLD` (currently `0.30`), and the implementation uses that value instead of scattering magic numbers through the code. A secondary `MIN_TITLE_SIMILARITY` guard helps avoid obvious false positives.
- **Duplicate merge behavior:** a record is kept only if it exceeds the configured fuzzy threshold and passes the safety checks. The engine does not merge findings when both have different non-null CVE IDs, and it avoids merging clearly different vulnerabilities even when text overlap is high.
- **Schema preservation:** representative findings keep the original normalized fields untouched. The dedupe engine does not rewrite or invent schema fields; it only chooses which normalized finding records to retain.
- **Tests:** the implementation includes `dedupe/tests/test_dedupe.py` covering exact duplicates, identical `finding_id` values, distinct findings, fuzzy duplicates, different CVEs with similar descriptions, missing/null description/evidence, empty input, single-item input, and threshold behavior.
- **Run the dedupe tests:** from the repository root, run `python -m pytest dedupe/tests/test_dedupe.py -q`.

---

## 7. Normalized Finding Schema (`schema/finding_schema.json`)

This is the contract every parser outputs into and every downstream module (dedupe, enrich, scoring) reads from. Validated against **real output from all four scanners** (Nuclei, ZAP, Nmap, OpenVAS) run against OWASP Juice Shop.

```
finding_id       -- hash(source_scanner + template_id + host + port [+ sub_id]) — sub_id (Nuclei: matcher-name | ZAP: instance id | OpenVAS: result id) prevents collisions when one template/alert legitimately fires multiple distinct findings on the same host+port (see ingest/validators.py::compute_finding_id)
source_scanner   -- "nuclei" | "zap" | "nmap" | "openvas"
template_id      -- Nuclei: "swagger-api" | ZAP: alertRef e.g. "90004-2" (falls back to pluginid if absent — see structural notes) | Nmap: vulners id | OpenVAS: nvt.oid
title            -- info.name | alert/name | "Open port: mysql (3306)" | result.name
description      -- info.description | desc (strip HTML) | service+version string | result.description
severity_raw     -- info.severity | derived from riskcode | "info" default | threat (Log/Low/Medium/High/Critical)
severity_normalized -- severity_raw mapped onto the shared info/low/medium/high/critical scale (see table below) — added to the schema so dedupe/enrich/scoring never have to re-derive it from four different raw scales
confidence       -- null (Nuclei) | ZAP conf (1–3) | Nmap service.conf (0–10) | OpenVAS qod.value (0–100)
cve_id           -- classification.cve-id | null (ZAP baseline rarely has this) | script.elem[id] if CVE-format | nvt ref type=cve (nullable)
vuln_ref         -- null | null | vulners ID when not a real CVE (e.g. "NODEJS:602") | null
cwe_id           -- classification.cwe-id | cweid | null | null (OpenVAS uses its own NVT family taxonomy)
cvss_score       -- derived from cvss-metrics | null | script.elem[cvss] | nvt.cvss_base / severity
host             -- host | parsed from instances[].uri | scan target IP | host (IP)
hostname         -- null | null | null | host.hostname
port             -- port | parsed from instances[].uri | portid | parsed from port field
protocol         -- null | null | protocol attr (tcp/udp) | parsed from port field
url              -- matched-at | instances[].uri (ONE ROW PER INSTANCE for ZAP) | null | null
cpe              -- null | null | service.cpe | parsed from description if present
evidence         -- extracted-results | instances[].evidence | service.product+version string | description
solution         -- null | solution (strip HTML) | null | nvt.solution / parsed from tags field
is_exploit       -- null | null | script.elem[is_exploit] (boolean) | null
first_seen       -- timestamp | scan "created" timestamp | scan run timestamp | creation_time
raw_ref          -- pointer to original file + line/index/result id (never duplicate full request/response into DB)
```

### Severity normalization table (critical — 4 different scales)

| Normalized | Nuclei | ZAP (riskcode) | Nmap (derived) | OpenVAS (`threat`) |
|---|---|---|---|---|
| info | info | 0 | (no vuln match) | Log |
| low | low | 1 | low CVSS | Low |
| medium | medium | 2 | mid CVSS | Medium |
| high | high | 3 | high CVSS | High |
| critical | critical | — (ZAP has no critical) | critical CVSS | Critical |

### Key structural notes for parser authors

- **ZAP:** one `alert` object contains an `instances[]` array — must be exploded into **one normalized row per instance**, not one row per alert. Two real-data gotchas found while building the parser: (1) `pluginid` is coarser than it looks — our fixture has pluginid `90004` shared by two genuinely different alerts (Cross-Origin-Embedder-Policy vs Cross-Origin-Opener-Policy, distinguished only by `alertRef` "90004-2" vs "90004-3") and pluginid `10049` shared by three, so `template_id` uses `alertRef` (falling back to `pluginid` only if absent) to avoid conflating distinct vulnerability types; (2) some alerts (e.g. "Timestamp Disclosure - Unix") fire multiple instances against the *same* URI (different embedded timestamps in one file), so even the instance URL isn't a safe `finding_id` disambiguator — use ZAP's own per-instance `id` instead (already unique across the site).
- **Nmap:** every open port becomes a row, whether or not it has a vulners `<script>` match. Ports without a vulners match still get logged as an info-severity "open service exposed" finding (`cve_id: null`, matching the "(no vuln match)" → `info` row in the severity table above) — attack surface visibility matters for a SOC even without a CVE. A port *with* one or more vulners matches gets one row per match instead (mirroring ZAP's `instances[]` explosion), each with severity bucketed from that match's CVSS score (0.0 also reads as `info`; see `ingest/parsers/nmap_parser.py`).
- **OpenVAS:** `nvt.tags` is a single pipe-delimited string (`key=value|key=value|...`) that must be split to extract `summary`, `insight`, `solution`, `cvss_base_vector`. The `qod.value` (Quality of Detection, 0–100) is a genuinely useful confidence signal, more precise than ZAP's 1–3 scale.
- **All four scanners produce mostly `info`/`Log`-severity findings against a modern containerized app like Juice Shop** — this is expected and should be called out explicitly in the demo narrative (see §11).

---

## 8. Local Test Environment (used to generate real fixture data)

**Do not scan anything you don't own or have explicit permission for.**

| Target | How to run |
|---|---|
| OWASP Juice Shop | `docker run -d -p 3000:3000 bkimminich/juice-shop` |
| DVWA | `docker run -d -p 80:80 vulnerables/web-dvwa` (login `admin`/`password`, click "Create/Reset Database" on first run) |

Keep both running throughout development as the safe, repeatable sandbox.

---

## 9. Scanner Setup Notes & Known Gotchas

### Nuclei
- Install: prebuilt binary from `github.com/projectdiscovery/nuclei/releases` (Windows: `nuclei_X.X.X_windows_amd64.zip`)
- **Windows/Chrome may flag the download as "dangerous"** — this is a known false positive for security tooling downloaded from official GitHub releases. Verify via the checksums file if in doubt.
- Update templates before first use: `nuclei -update-templates`
- Run: `nuclei -u http://127.0.0.1:3000 -jsonl -o nuclei-output.jsonl`
- **On Windows, use `127.0.0.1` instead of `localhost`** — `localhost` can fail to resolve due to IPv6/IPv4 conflicts with Docker Desktop networking.
- Output format: JSONL (one JSON object per line) — easiest of the four to parse.

### OWASP ZAP
- Install via Docker: `docker pull zaproxy/zap-stable`
- Baseline (passive-only) scan:
  ```
  docker run -v %cd%:/zap/wrk/:rw -t zaproxy/zap-stable zap-baseline.py -t http://host.docker.internal:3000 -J zap-report.json
  ```
- **`host.docker.internal` failures ("Network is unreachable") are very often caused by the target container being crashed/stopped, not a real networking issue.** Always `docker ps` to confirm the target is actually `Up` before debugging Docker networking.
- Fallback if `host.docker.internal` genuinely doesn't resolve: put both containers on a shared custom network (`docker network create pentest-net`, `docker network connect pentest-net <target-container>`) and target the container by name.
- Report format: nested JSON, one `alert` object per finding **type**, each containing an `instances[]` array of specific URLs.

### Nmap
- Windows installer includes Npcap as a dependency — accept default install options for both.
- Add the `vulners.nse` script for CVE-tagged output (download into the Nmap `scripts/` folder — **requires an elevated/Administrator terminal** on Windows due to `Program Files` write permissions). Then run `nmap --script-updatedb`.
- Run: `nmap -sT -sV --script vulners -oX nmap-output.xml <target>`
  - `-sT` (TCP connect scan) is more reliable than the default SYN scan on Windows without full raw-socket privileges.
- A service labeled `tcpwrapped` or `<service>?` means Nmap could not confidently fingerprint it — this is a legitimate, expected result for modern Node.js/Express apps, not an error.
- vulners CPE matching can occasionally return **loosely-related or mismatched results** (e.g., a Node.js advisory matching a MySQL CPE string) — treat automated CVE matches from any scanner as a signal to verify, not as ground truth. This is worth calling out explicitly in team documentation/interview answers.

### OpenVAS / Greenbone Community Edition
- **This is the heaviest scanner to stand up** — 19-container Docker Compose stack, ~15GB+ of image pulls, and feed sync (CVE/CPE/NVT data) that can take 30 min to a few hours on first run. Start this **first**, in parallel with everything else, if using it at all.
- Official install docs: `https://greenbone.github.io/docs/latest/22.4/container/index.html` (compose file: `https://greenbone.github.io/docs/latest/_static/compose.yaml`)
- Minimum requirements: 4GB RAM / 20GB disk (recommended 8GB / 60GB) — check Docker Desktop's resource allocation if containers crash under load.
- Setup:
  ```
  curl -f -O -L https://greenbone.github.io/docs/latest/_static/compose.yaml
  docker compose -f compose.yaml pull
  docker compose -f compose.yaml up -d
  docker compose -f compose.yaml exec -u gvmd gvmd gvmd --user=admin --new-password="<password>"
  ```
- Web UI: `https://127.0.0.1` (self-signed cert — click through the browser warning; this is expected for local-only tools). Check **Administration → Feed Status** — all four feed types (NVT, SCAP, CERT, GVMD_DATA) must show "Current" before scanning.
- A `gvmd` container abort/crash during initial DB migration under heavy load is a known, usually self-healing occurrence (restart policy is `condition: any`) — confirm recovery via `docker compose ps` showing `(healthy)` before treating it as a blocker.
- **Export gotcha:** the default results filter is `levels=chml` (Critical/High/Medium/Low only) — if all your findings are Log-severity (very likely against a modern containerized target), the exported XML `<results>` block will come back **empty** even though `result_count` shows the correct total. Fix: filter by `task_id` on the Results page directly (bypasses the severity-level restriction), or explicitly include Log level before exporting.
- Report XML: `<result>` blocks contain `nvt.tags` as a single pipe-delimited string requiring parsing (see §7).
- Against a modern containerized target like Juice Shop, OpenVAS will likely return mostly/only Log-level informational findings — its engine is strongest against traditional infrastructure (unpatched OS, legacy network services), not containerized web apps. This is expected, not a failure.

---

## 10. Security & Safety Constraints (non-negotiable)

- **Never scan any target you do not own or have explicit written permission to test.** Only DVWA/Juice Shop (or other explicitly-authorized lab targets) are in scope.
- **XXE (XML External Entity) risk:** ZAP, OpenVAS, and Nmap all output XML. Treat all XML input as untrusted, even "your own" scan output. Use `defusedxml` in Python, never the stdlib `xml.etree.ElementTree`, which resolves external entities by default.
- Validate/sanitize all uploaded scanner files before parsing (size limits, schema checks, graceful handling of malformed/partial files — one bad file must not crash the pipeline).
- Never commit real secrets (`NVD_API_KEY`, `GITHUB_TOKEN`, `DB_URL`, `JWT_SECRET`) — only `.env.example` with placeholder values goes into version control. Real `.env` stays in `.gitignore`.
- JWT auth + RBAC (analyst vs admin) gates dashboard and API access; all actions should be audit-logged.
- Least-privilege API access for the GitHub Issues ticketing integration — scope the token narrowly.
- Automated CVE/vuln matches (especially from vulners/Nmap) are a **signal to verify**, not ground truth — do not present them in the dashboard as definitively confirmed without noting the match confidence.

## 11. Demo Strategy & Talking Points

- Pre-run all scans against DVWA/Juice Shop beforehand and save output as fixtures — **never scan live on stage.**
- Load ~150–200 raw, overlapping findings across 3+ tools into the pipeline for the live demo.
- Run the pipeline live and show dedup collapsing the count.
- Make 1–2 genuinely live KEV/EPSS calls as proof; serve the rest from cache (`demo/cached_kev_epss_responses.json`).
- Show the ranked, scored output and an auto-created ticket with owner + SLA.
- Close on the dashboard's before/after noise-reduction number and the business case.
- **Honest framing to use if judges ask "why are most findings just Log/Info severity":** a modern containerized target like Juice Shop doesn't have the legacy-infrastructure vulnerabilities that Nmap+vulners or OpenVAS are strongest at catching — this is realistic scanner behavior, not a broken pipeline, and it's exactly why cross-scanner correlation (catching what each tool is actually good at) matters more than trusting any single scanner's severity rating.
- Confirmed real cross-scanner overlap (already observed in testing): ZAP and Nuclei both independently flagged missing CSP / Cross-Origin-Embedder-Policy / deprecated Feature-Policy headers on Juice Shop — good concrete evidence for the dedup story.

---

## 12. Build Phases

| Phase | Focus | Exit Criteria |
|---|---|---|
| 1 — Foundation | Ingestion parsers, normalization schema, exact-match dedup, DB schema | ≥2 scanner formats parse cleanly into one normalized schema |
| 2 — Core Intelligence | KEV/NVD/EPSS enrichment, composite scoring formula, fuzzy TF-IDF dedup | Every finding carries a real KEV/CVSS/EPSS-driven score |
| 3 — Integration & Interface | Ticketing integration, dashboard skeleton, JWT/RBAC auth | End-to-end pipeline runs from raw input to a ranked ticket |
| 4 — Proof & Polish | Real test-lab scans for the dataset, precision/noise metrics, dashboard polish, full dry-run | Before/after noise-reduction number is real and reproducible |
| Final — Rehearsal | Full 8-person walkthrough rehearsal; bug-fix buffer; fallback data cached | Everyone can answer their role's interview questions cold |

---

## 13. Key Risks & Mitigations

| Risk | Mitigation |
|---|---|
| NVD/EPSS API rate limits | Cache responses; pre-fetch demo dataset as fallback |
| Not enough overlapping findings for dedup demo | Deliberately scan the same lab targets with multiple tools |
| Fuzzy dedup false-merges | Threshold tuning + manual override + audit log |
| Live external API failure during demo | Cache exact demo data beforehand; only 1–2 calls live |
| OpenVAS setup overhead/fragility | Default to 3 scanners (Nuclei + ZAP + Nmap) if OpenVAS setup time/resources become a blocker — problem statement only requires 2–3 |
| One bad/malformed scanner file crashing the whole pipeline | Per-file validation and graceful degradation in `ingest/validators.py` |

---

## 14. Things To Do

- Lock `schema/finding_schema.json` early (Phase 1) and treat changes to it as team-wide announcements, not silent edits.
- Commit real scanner fixture output (from real DVWA/Juice Shop scans) into `evaluation/fixtures/raw_scans/` for everyone to test against.
- Use `defusedxml` for all XML parsing (ZAP, Nmap, OpenVAS outputs).
- Document severity-scale mapping (§7) wherever scoring/normalization logic lives.
- Cache all external threat-intel API responses for demo reliability.
- Keep this README updated continuously (see top of file).

## 15. Things NOT To Do

- Do not scan any host/service you don't own or have explicit permission to test.
- Do not use `xml.etree.ElementTree` (or any non-hardened XML parser) on scanner output — XXE risk.
- Do not commit real API keys/secrets/passwords anywhere in the repo.
- Do not build a custom ML exploit-prediction model — EPSS already covers this; out of scope by design.
- Do not silently change the normalized schema after other members have started building against it.
- Do not rely on live external API calls during the actual stage demo beyond 1–2 illustrative calls — cache everything else.
- Do not present an automated CVE/vulners match as definitively confirmed without surfacing its confidence/match quality.

---

## 16. Open Items / Not Yet Decided

- Whether every Nmap-detected open port becomes a "finding" (info-severity, no CVE) or only ports with an actual vuln match — current recommendation (§7) is to log all open ports, since attack-surface visibility has value to a SOC analyst even without a CVE, but this should be confirmed with Member 4 (Scoring) since it affects volume going into the scoring stage.
- Final decision on whether OpenVAS stays in scope for the final submission given its setup overhead (see §13).
