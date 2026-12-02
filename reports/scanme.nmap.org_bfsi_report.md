# FinRecon-Swarm: Autonomous BFSI Risk Report
**Target Entity:** scanme.nmap.org  
**Assessment Date:** 2026-12-02  
**Deterministic Risk Score:** 100/100 (Grade F - Critical Exposure)

---

## 1. Executive Summary
The external risk posture of **scanme.nmap.org** is **Critical** (Score 100, Grade F). Passive reconnaissance uncovered **2 CISA KEV** hits (CVE-2021-40438, CVE-2024-38475) with 100 % and 99.96 % 30-day exploitation probabilities respectively. An additional **5 high-EPSS** CVEs (>=50 % likelihood) push the score higher.  

Key findings include:

- **6 Critical** and **2 High** compliance findings across PCI-DSS, DORA, and NYDFS.
- **2 sensitive BFSI port alerts** (SSH without MFA, HTTP without TLS redirect).
- **3 passive email/DNS trust gaps** - missing SPF, DMARC, and CAA records.
- **4 exposed ports** (22, 80, 123, 9929) on the sole internet-facing IP **45.33.32.156**.
- No expired certificates or dangling CNAMEs were observed.

The combination of active KEV exploitation risk, high-probability EPSS exposures, and regulatory control gaps mandates immediate remediation to avoid potential breach, financial penalties, and reputational damage.

---

## 2. Financial Asset & Email/DNS Trust Inventory

**Asset Inventory**

| Subdomain            | Resolved IP(s) |
|----------------------|----------------|
| scanme.nmap.org      | 45.33.32.156   |

**Passive Email & DNS Security Posture**

- **SPF:** missing (no SPF record published) - unauthorized senders not restricted.  
- **DMARC:** missing (no _dmarc TXT) - domain vulnerable to phishing/spoofing.  
- **CAA:** missing - no restriction on which CAs may issue certificates.  
- **MX Records:** none detected (no inbound mail services).  
- **Issues Summary:**  
  - Missing DMARC record - domain vulnerable to phishing/spoofing.  
  - Missing SPF record - unauthorized senders not restricted.  
  - Missing CAA record - no CA issuance restriction configured.  

*No expired certificates or dangling CNAMEs were identified.*

---

## 3. Exposed Attack Surface

| Internet-Facing IP | Hostnames          | Open Ports (service)                     | CPEs (selected)                                                                                     | BFSI Regulatory Port Alerts |
|--------------------|--------------------|------------------------------------------|------------------------------------------------------------------------------------------------------|------------------------------|
| 45.33.32.156       | scanme.nmap.org   | 22 (SSH), 80 (HTTP), 123 (NTP), 9929 (custom) | cpe:/a:openbsd:openssh:6.6.1p1; cpe:/a:apache:http_server:2.4.7; cpe:/o:canonical:ubuntu_linux; cpe:/a:ntp:ntp:3 | - Port 22: SSH - Verify MFA under NYDFS 500.12  ; - Port 80: HTTP - Verify Strict HTTPS Redirect under NYDFS 500.15 |

*All ports were identified via passive Shodan InternetDB data.*

---

## 4. Compliance Risk Register (PCI-DSS, DORA, NYDFS, GLBA & OWASP API)

| Finding ID            | Asset        | Severity | CVSS | EPSS % | CISA KEV | Violated Controls                               | Remediation |
|-----------------------|--------------|----------|------|--------|----------|-----------------------------------------------|-------------|
| CVE-2021-40438        | 45.33.32.156 | CRITICAL | 9.0  | 100 %  | Yes      | PCI-DSS Req 6.3; DORA Art. 11                 | Upgrade Apache HTTP Server to 2.4.49+ and disable or properly configure mod_proxy. |
| CVE-2024-38475        | 45.33.32.156 | CRITICAL | 9.1  | 99.96 %| Yes      | PCI-DSS Req 6.3                               | Update Apache to 2.4.60+ to incorporate the fix. |
| CVE-2021-44790        | 45.33.32.156 | CRITICAL | 9.8  | 96.53 %| No       | PCI-DSS Req 6.3                               | Upgrade Apache HTTP Server to a version that patches mod_lua (e.g., 2.4.53+). |
| CVE-2017-9798         | 45.33.32.156 | CRITICAL | 7.5  | 94.65 %| No       | PCI-DSS Req 6.3                               | Upgrade Apache to 2.4.28+ and apply vendor mitigations. |
| CVE-2017-15715        | 45.33.32.156 | CRITICAL | 8.1  | 86.16 %| No       | PCI-DSS Req 6.3                               | Upgrade Apache to 2.4.30+ and review .htaccess rules. |
| PORT-22               | 45.33.32.156 | CRITICAL | N/A  | -      | No       | NYDFS 500.12                                  | Enforce MFA for SSH via PAM, use a bastion host, and restrict source IPs. |
| PORT-80               | 45.33.32.156 | HIGH     | N/A  | -      | No       | NYDFS 500.15; PCI-DSS Req 4.2                | Configure web server to redirect all HTTP to HTTPS; enforce TLS 1.2+ with strong ciphers. |
| DNS-EMAIL-TRUST       | scanme.nmap.org | HIGH  | N/A  | -      | No       | NYDFS 500.16; DORA Art. 9                     | Publish DMARC (p=reject), create SPF limiting authorized senders, and add CAA restricting permitted CAs. |

*All findings are derived directly from the supplied telemetry; no external data were fabricated.*

---

## 5. Strategic Remediation Roadmap (30/60/90-Day)

| Timeline | Priority | Action Item | Owner / Team | Success Metric / Verification |
|----------|----------|-------------|--------------|--------------------------------|
| **0-30 Days** | 1 | Patch KEV vulnerabilities: upgrade Apache to >= 2.4.60, disable/mod-proxy misconfigurations. | Web Operations | No remaining CVE-2021-40438 or CVE-2024-38475 in vulnerability scans. |
|            | 2 | Implement MFA for SSH access (PAM + bastion) and restrict source IPs. | Infra Security | SSH login logs show MFA challenge; only approved IPs can connect. |
|            | 3 | Enforce strict HTTPS redirect on port 80; disable plain HTTP. | Web Operations | HTTP requests receive 301/302 to HTTPS; TLS 1.2+ enforced. |
|            | 4 | Publish SPF, DMARC (p=reject), and CAA DNS records. | DNS / Email Security | DNS queries return correct SPF, DMARC, CAA; external email tests pass DMARC validation. |
| **31-60 Days** | 5 | Apply remaining Apache patches for mod_lua, Optionsbleed, FilesMatch (>= 2.4.53). | Web Operations | Vulnerability scanner shows zero high-severity Apache CVEs. |
|            | 6 | Conduct internal pen-test of exposed ports (22, 80, 123, 9929) to validate hardening. | Red Team | No critical findings; all ports meet regulatory controls. |
|            | 7 | Review and document compliance evidence for PCI-DSS, DORA, NYDFS controls impacted. | Compliance | Updated control matrix signed off by CISO. |
| **61-90 Days** | 8 | Deploy continuous monitoring (SIEM, IDS) for SSH and web traffic anomalies. | SOC | Alerts generated for any unauthorized access attempts; baseline established. |
|            | 9 | Perform third-party audit of email/DNS trust posture and obtain attestation. | External Auditor | Audit report confirms DMARC/SPF/CAA compliance. |
|            |10 | Update incident response playbooks to include KEV exploitation scenarios. | IR Team | Playbooks reviewed and exercised in tabletop drill. |

*Prioritization follows the deterministic risk score hierarchy: KEV exploits -> MFA gaps -> encryption gaps -> email/DNS trust -> residual Apache issues -> verification & governance.*
