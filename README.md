# FinRecon-Swarm: Autonomous BFSI Agentic Cybersecurity Framework

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![LangGraph](https://img.shields.io/badge/Orchestration-LangGraph-1C3C3C?style=flat-square)](https://github.com/langchain-ai/langgraph)
[![LLMs](https://img.shields.io/badge/LLMs-Groq_%2B_Ollama_Failover-F55036?style=flat-square)](https://console.groq.com/)
[![UI](https://img.shields.io/badge/Frontend-Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Mode](https://img.shields.io/badge/Recon-100%25_Passive_OSINT-2E7D32?style=flat-square)](#ethical-guardrail)
[![CI](https://img.shields.io/github/actions/workflow/status/honeykushanth/finrecon-swarm/ci.yml?label=CI&style=flat-square)](.github/workflows/ci.yml)

**FinRecon-Swarm** is a solo-engineered, end-to-end autonomous multi-agent cybersecurity framework built with **LangGraph** and **100% free, open-weight LLMs** (Groq cloud inference with Cloud Fast-Tier Fallback and automatic local Ollama failover). Purpose-built for the **Banking, Financial Services, and Insurance (BFSI)** sector, it performs strictly passive external attack surface discovery, enriches vulnerabilities with **CISA KEV**, **FIRST.org EPSS**, and **NVD API 2.0**, computes a **deterministic 0-100 External Risk Score (Grade A-F)**, maps findings to financial regulatory controls, and generates CISO-ready **Markdown, Executive PDF, CSV, and JSON** deliverables.

---

## Ethical Guardrail

> **100% Passive Reconnaissance Only:** FinRecon-Swarm relies exclusively on public threat intelligence and passive telemetry (Certificate Transparency logs, DNS/DoH, BGP/ASN registries, Shodan InternetDB, CISA KEV, FIRST.org EPSS, NVD API 2.0, and OSV). It performs **zero active port scanning**, **zero active HTTP probing**, **zero credential testing**, and **zero exploitation**. Run only against authorized targets or explicitly permitted sandboxes (such as `scanme.nmap.org`).

---

## Live Demo

> **Demo Video:** End-to-end 100% passive BFSI assessment walkthrough showcasing live LangGraph agent orchestration, deterministic risk scoring, Executive PDF export, and the 24-bank Indian BFSI Sector Benchmark dashboard.

https://github.com/user-attachments/assets/a936f082-8860-4626-a3db-101f48269e07

---

## Key Engineering Highlights

* **Zero-Waste Policy Routing & 3-Tier LLM Failover:** `supervisor_node` acts as a **Deterministic Policy Router** (zero wasted LLM calls on state transitions), reserving LLM quota strictly for reasoning nodes (`vuln_agent` and `report_agent`). Primary synthesis uses Groq `openai/gpt-oss-120b` (JSON Mode) with automatic failover to Groq `openai/gpt-oss-20b` (**Cloud Fast-Tier Fallback**) and then local **Ollama (`llama3.1`)** on HTTP 429, timeout, or outage, backed by a deterministic report fallback so scans never crash.
* **Passive Email, DNS Trust & Takeover Checks:** Passively inspects **MX, SPF, DMARC, and CAA** DNS records via the resilient 3-tier resolver (`dnspython` -> OS socket -> Google DoH) and flags dangling `CNAME` records pointing to `NXDOMAIN` targets without sending HTTP requests to target servers.
* **CISA KEV + FIRST.org EPSS + NVD/OSV Prioritization:** Cross-references CVEs against live **CISA KEV** (ransomware/active exploitation), batch-queries **FIRST.org EPSS** in URL-safe chunks (50 CVEs per batch for hosts with 130+ CVEs) for 30-day exploitation probability (%), and enriches top priority CVEs via **NVD API 2.0** with **OSV.dev** fallback.
* **Deterministic BFSI Risk Scoring & Compliance Guardrail:** Pydantic v2 schemas (`state_schema.py`) and a deterministic reconciliation pass (`_reconcile_findings`) guarantee no KEV CVE, sensitive port alert, expired certificate, dangling CNAME, or email spoofing gap is ever dropped by an LLM, powering a mathematically grounded **0-100 Risk Score & A-F Grade** mapped across **RBI CTRRAF 2026 (`RBI/DoS/2026-27/410`), CERT-In, PCI-DSS v4.0, EU DORA, NYDFS Part 500, GLBA, and OWASP API Top 10**.
- **24-Bank Indian BFSI Batch Benchmarking:** `batch_runner.py` + `targets_bfsi_india.csv` passively benchmarks 24 Indian banking institutions across Public Sector, Private Sector, Regional Rural Banks (post-2025 "One State, One RRB" `.bank.in` entities), and Small Finance / Payments / Co-op Banks, generating per-bank deliverables plus aggregated CSV, Markdown, and Landscape A4 PDF sector reports with renewed-certificate CT filtering and tall-cell truncation guards.
* **Concurrent Network I/O & Resilient Retries:** Uses `ThreadPoolExecutor` concurrency for DNS/DoH resolution and Shodan InternetDB lookups, backed by a thread-local `requests.Session` with exponential retry/backoff.
* **Executive Streamlit Command Center & Scan History:** Live LangGraph node streaming, Risk Score/Grade card, Altair severity & regulatory framework charts, Email/DNS posture panel, JSON snapshot history (`reports/history/`), a **Sector Benchmark (Batch)** tab, and one-click **PDF, Markdown, CSV, and JSON** exports.

---

## Multi-Agent Architecture

```mermaid
flowchart TD
    START([Validated Target Domain]) --> SUP[Supervisor Node<br/>Deterministic Policy Router]
    SUP -->|Stage 1| OSINT[BFSI Asset & OSINT Mapper<br/>crt.sh + Concurrent 3-Tier DNS/DoH + SPF/DMARC/CAA/CNAME + ASN]
    OSINT --> SUP
    SUP -->|Stage 2| INFRA[Infrastructure Profiler<br/>Concurrent Shodan InternetDB + BFSI Port & DORA Vendor Alerts]
    INFRA --> SUP
    SUP -->|Stage 3| VULN[Vulnerability & Compliance Analyst<br/>Groq gpt-oss-120b + CISA KEV + EPSS + NVD/OSV + Guardrail Reconciliation]
    VULN --> SUP
    SUP -->|Stage 4| REPORT[Report Synthesizer<br/>Groq gpt-oss-120b -> Risk Score + Markdown + Executive PDF + Snapshot]
    REPORT --> SUP
    SUP -->|Complete| END([Streamlit Dashboard / Batch Consumer])

    VULN -.->|Tier 2: Cloud Fast-Tier Fallback| FAST[Groq gpt-oss-20b]
    REPORT -.->|Tier 2: Cloud Fast-Tier Fallback| FAST
    FAST -.->|Tier 3: HTTP 429 / Outage Failover| OLLAMA[(Local Ollama llama3.1)]
```

---

## Agent Swarm & Open-Source LLM Mapping

| Agent Node | Responsibility | Primary Tier | Secondary & Local Failover | Equipped Tools |
| :--- | :--- | :--- | :--- | :--- |
| **Supervisor** | **Deterministic Policy Router** (stateful DAG transitions & loop protection) | Deterministic Python Policy | N/A (0 LLM tokens) | LangGraph State Router |
| **BFSI OSINT Mapper** | Passive subdomain discovery, expired SSL detection, DNS/DoH, SPF/DMARC/CAA, dangling CNAMEs, ASN | Deterministic Tool Node | N/A | `crt.sh`, `dnspython` + DoH, BGPView / `ipinfo.io` |
| **Infrastructure Profiler** | Concurrent passive port/service/CPE profiling, BFSI port & supply-chain alerts | Deterministic Tool Node | N/A | Shodan InternetDB API |
| **Vulnerability & Compliance Analyst** | CISA KEV + EPSS + NVD/OSV enrichment, BFSI control mapping, Pydantic reconciliation, Risk Score | Groq (`openai/gpt-oss-120b`, JSON Mode) | Groq `openai/gpt-oss-20b` -> Ollama (`llama3.1`) | CISA KEV, FIRST.org EPSS, NVD 2.0, OSV.dev, `bfsi_compliance_kb.md` |
| **Report Synthesizer** | CISO-ready Markdown, Executive PDF banner/tables, and JSON snapshot persistence | Groq (`openai/gpt-oss-120b`) | Groq `openai/gpt-oss-20b` -> Ollama (`llama3.1`) | `report_template.md`, `fpdf2` PDF Exporter |

---

## BFSI Regulatory Compliance Coverage

All vulnerability, perimeter, and DNS/email trust findings are evaluated against `bfsi_compliance_kb.md`:

| Regulatory Framework | Primary Focus | Automated Trigger Examples |
| :--- | :--- | :--- |
| **PCI-DSS v4.0** | Cardholder data & payment infrastructure | Unpatched CVEs > 30 days & high EPSS >= 50% (Req 6.3), expired TLS or missing DNS CAA (Req 4.2), internet-exposed databases (Req 11.2), default configs (Req 2.2) |
| **DORA (EU)** | Operational resilience & ICT supply chain | DoS risks, dangling CNAMEs & missing DMARC/SPF (Art. 9), CISA KEV ransomware chains & exposed backup/RDP/SMB ports (Art. 11), third-party appliances like Citrix/Fortinet/Cisco/F5 (Art. 28) |
| **NYDFS 23 NYCRR Part 500** | Banking cybersecurity baseline | Exposed RDP/SSH/VPN remote access lacking MFA verification (Sec 500.12), unencrypted HTTP/FTP/Telnet (Sec 500.15), anti-spoofing DMARC/SPF governance (Sec 500.16) |
| **GLBA Safeguards Rule** | Consumer financial privacy | Information disclosure & dangling CNAME subdomain takeover risks exposing PII |
| **OWASP API Top 10** | Open Banking & mobile API security | Unauthenticated API exposure (API1:2023) and SSRF-vulnerable web frameworks (API7:2023) |
| **RBI CTRRAF 2026 (`DoS/2026-27/410`) & CERT-In** | Indian banking cyber resilience & 6-hr reporting | Legacy subdomains/dangling CNAMEs (Para 49), unpatched KEV/EPSS CVEs (Para 98, Paras 151-155), exposed SSH/RDP (Paras 104/105/110), third-party appliances (Para 126), expired TLS/plaintext/missing CAA (Para 140), missing/weak DMARC/SPF (Paras 175-190) |

---

## Empirical Sector Benchmark Snapshot (24 Indian Banks)

Evaluated 100% passively across 24 Indian banking domains (6 per category; 23/24 full CT coverage + 1 graceful root-domain fallback on upstream `crt.sh` 502, zero pipeline failures):

| Banking Category | Banks | Mean Risk Score | Max Score | DMARC Enforced | Strict SPF (`-all`) | DNS CAA |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Small Finance / Payments / Co-op** | 6 | 42.7 | 79 | 83% (5/6) | 33% (2/6) | 17% (1/6) |
| **Public Sector Banks (PSUs)** | 6 | 42.2 | 86 | 67% (4/6) | 50% (3/6) | 50% (3/6) |
| **Regional Rural Banks (RRBs, `.bank.in`)** | 6 | 41.7 | 57 | 67% (4/6) | 67% (4/6) | 0% (0/6) |
| **Private Sector Banks** | 6 | 38.2 | 45 | 100% (6/6) | 100% (6/6) | 17% (1/6) |
| **Sector Overall** | **24** | **41.2** | **86** | **79.2% (19/24)** | **62.5% (15/24)** | **20.8% (5/24)** |

*Individual bank snapshots and PDFs remain local in git-ignored `reports/batch/` for responsible disclosure.*

---

## Quickstart

### 1. Clone & Create Virtual Environment
```powershell
git clone https://github.com/honeykushanth/finrecon-swarm.git
cd finrecon-swarm
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure API Key & Local Failover
1. Copy `.env.example` to `.env` and insert your free API key from [console.groq.com](https://console.groq.com/).
2. Install [Ollama](https://ollama.com/download) and pull the local failover model:
```powershell
ollama pull llama3.1
```

### 3. Launch the Streamlit Command Center
```powershell
streamlit run app.py
```
Open `http://localhost:8501`, select an authorized target (e.g., `scanme.nmap.org`), and inspect live agent progress, Risk Score/Grade, Altair charts, Email/DNS posture, scan history, and **PDF / Markdown / CSV / JSON** exports.

### 4. Headless CLI & 24-Bank Passive Sector Benchmark
Run a single target from the CLI (writes `.md`, `.pdf`, and a history `.json` snapshot):
```powershell
python -m agents.graph scanme.nmap.org
```
Run the strictly passive 24-bank Indian BFSI sector benchmark (supports `--limit`, `--delay`, and `--resume`):
```powershell
python batch_runner.py --input targets_bfsi_india.csv --delay 5 --resume
```
Outputs per-bank JSON/MD/PDF files plus `sector_benchmark_summary.csv`, `sector_benchmark_report.md`, and `sector_benchmark_report.pdf` inside `reports/batch/` (viewable directly in the Streamlit **Sector Benchmark (Batch)** tab).

Import `run_finrecon_swarm` directly in Python:
```python
from agents.graph import run_finrecon_swarm

for domain in ["scanme.nmap.org", "example.com"]:
    state = run_finrecon_swarm(domain, save_artifacts=True, save_history=True)
    print(domain, state["risk_metrics"]["risk_score"], state["risk_metrics"]["risk_grade"], state["snapshot_path"])
```
Sample outputs for `scanme.nmap.org` are included in `reports/scanme.nmap.org_bfsi_report.md` and `reports/scanme.nmap.org_bfsi_report.pdf`.

---

## Automated Testing & CI

Tests are split into an offline mocked unit suite (also executed automatically via `.github/workflows/ci.yml`) and a live integration suite:

```powershell
# Fast offline mocked unit tests (21 tests: validation, renewed-cert CT filtering, DNS/DoH, SPF/DMARC/CAA, dangling CNAME, EPSS chunking, RBI 2026, canonical controls, Risk Score, failover, batch resume, Portrait/Landscape & tall-cell PDFs)
python -m unittest tests.test_unit -v

# Live integration tests against scanme.nmap.org and local Ollama failover (4 tests)
python -m unittest tests.test_integration -v

# Full discovery suite (25 tests)
python -m unittest discover -s tests -v
```

---

## Repository Structure

```text
finrecon-swarm/
├── app.py                     # Streamlit Command Center (Risk Score, Altair charts, Sector Benchmark, exports)
├── batch_runner.py            # Passive multi-bank batch scanner & CSV/MD/PDF sector aggregator
├── targets_bfsi_india.csv     # 24 DNS-validated Indian banks (PSU, Private, RRB, Small Finance/Payments)
├── state_schema.py            # Pydantic v2 models & LangGraph AgentState TypedDict schema
├── llm_factory.py             # Groq 120b -> Cloud Fast-Tier Fallback (20b) -> local Ollama failover engine
├── bfsi_compliance_kb.md      # Authoritative PCI-DSS v4.0, DORA, NYDFS, GLBA, OWASP API, RBI 2026 & CERT-In KB
├── report_template.md         # Executive BFSI report structure template
├── requirements.txt           # Cleaned project dependencies
├── .env.example               # Environment variable template (safe for version control)
├── .github/workflows/ci.yml   # GitHub Actions syntax & offline unit test CI
├── agents/
│   ├── nodes.py               # Deterministic Policy Router, OSINT, Infra, Compliance Guardrail, Report nodes
│   └── graph.py               # Stateful LangGraph DAG compiler, CLI & programmatic batch runner
├── tools/
│   ├── http_client.py         # Thread-local requests.Session with exponential retry/backoff
│   ├── osint_tools.py         # Passive crt.sh, concurrent 3-tier DNS/DoH, SPF/DMARC/CAA, dangling CNAME, ASN
│   ├── infra_tools.py         # Concurrent Shodan InternetDB profiler + BFSI port/vendor risk engine
│   ├── vuln_tools.py          # CISA KEV + FIRST.org EPSS (chunked) + NVD API 2.0 + OSV.dev engine
│   └── agent_tools.py         # LangChain @tool wrappers
├── utils/
│   ├── validation.py          # RFC domain & IPv4 validation/normalization
│   ├── risk_scoring.py        # Deterministic 0-100 Risk Score, A-F Grade & framework counts
│   ├── pdf_exporter.py        # Portrait & Landscape A4 executive PDF generator with KPI strip & cell-truncation guard
│   ├── history.py             # JSON scan snapshot persistence & loader (reports/history/)
│   └── logging_config.py      # Structured, secret-safe logger
├── tests/
│   ├── test_unit.py           # Offline mocked unit tests
│   └── test_integration.py    # Live sandbox & local Ollama failover verification tests
└── reports/                   # Curated sandbox samples (scanme.nmap.org); reports/history/ and reports/batch/ gitignored
```
