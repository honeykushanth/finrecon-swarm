# FinRecon-Swarm: Autonomous BFSI Risk Report
**Target Entity:** {{target_domain}}
**Assessment Date:** {{current_date}}
**Deterministic Risk Score:** {{risk_score}}/100 (Grade {{risk_grade}} - {{risk_label}})

---

## 1. Executive Summary
*(Provide a concise CISO-level summary citing exact External Risk Score/Grade, CISA KEV count, EPSS exposure, critical perimeter alerts, and passive email/DNS trust posture.)*

## 2. Financial Asset & Email/DNS Trust Inventory
*(Present a Markdown table mapping ONLY resolved subdomains from `subdomain_ip_map` to their exact IPv4 addresses, and list any `unresolved_subdomains` separately as Unresolved / Historical CT Records. Include a compact passive Email & DNS Security Posture summary covering SPF, DMARC, MX, CAA, unrenewed expired certificates, and any dangling CNAME records.)*

## 3. Exposed Attack Surface
*(Present a Markdown table of internet-facing IPs, hostnames, open ports, CPEs, and BFSI regulatory port/vendor alerts discovered passively via Shodan InternetDB.)*

## 4. Compliance Risk Register (PCI-DSS, DORA, NYDFS, GLBA, OWASP API & RBI 2026)
*(Map all findings from `compliance_risk_register` grounded in `bfsi_compliance_kb.md`, showing Finding ID, Asset, Severity, CVSS, EPSS %, CISA KEV, Violated Controls, and Remediation.)*

## 5. Strategic Remediation Roadmap (30/60/90-Day)
*(Provide a prioritized 0-30, 31-60, and 61-90 day remediation table with concrete technical actions and measurable verification criteria.)*
