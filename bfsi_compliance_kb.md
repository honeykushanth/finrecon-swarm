# FinRecon-Swarm: BFSI Compliance & Risk Mapping Knowledge Base

## LLM Evaluation Instructions
You are an expert BFSI Vulnerability & Compliance Analyst. Cross-reference all incoming technical findings (CVEs, EPSS scores, open ports, exposed services, expired certificates, email/DNS trust posture, and dangling CNAMEs) against the following regulatory frameworks. When a trigger condition is met, tag the finding with the corresponding Regulatory Control and apply the required Severity Modifier.

---

## 1. PCI-DSS v4.0 (Payment Card Industry Data Security Standard)
**Scope:** Any infrastructure handling, transmitting, or adjacent to credit card data or payment gateways.

* **Requirement 2.2: System Configuration Defaults**
  * *Trigger:* Discovery of default credentials, default vendor banners, unauthenticated administrative portals, or default installations on exposed infrastructure.
  * *Severity Modifier:* Elevate to **HIGH**.
* **Requirement 4.2: Protection of Data in Transit & Certificate Governance**
  * *Trigger:* Discovery of SSL/TLS vulnerabilities, expired SSL certificates, untrusted self-signed certificates, weak cipher suites, or missing DNS CAA certificate issuance controls on financial domains or subdomains (`pay`, `secure`, `checkout`, `api`).
  * *Severity Modifier:* Elevate expired/vulnerable TLS on payment endpoints to **CRITICAL**; missing DNS CAA to **MEDIUM**.
* **Requirement 6.3: Security Vulnerability Identification & Prioritization**
  * *Trigger:* Any CVE published more than 30 days ago found on internet-facing assets, or CVEs with high exploitation probability (FIRST.org EPSS >= 50%).
  * *Severity Modifier:* Elevate EPSS >= 50% to **HIGH** (or **CRITICAL** if CVSS >= 7.0 or in CISA KEV); otherwise standard CVSS applies.
* **Requirement 11.2: External Network Vulnerability Scans**
  * *Trigger:* Discovery of exposed internal databases (e.g., MongoDB 27017, Redis 6379, PostgreSQL 5432, MySQL 3306, MSSQL 1433) accessible from the public internet without network segmentation.
  * *Severity Modifier:* Elevate to **CRITICAL**.

## 2. DORA (Digital Operational Resilience Act - EU)
**Scope:** Protection against systemic banking failures, third-party vendor risks, and widespread outages.

* **Article 9: Protection and Prevention**
  * *Trigger:* Vulnerabilities related to resource exhaustion, DoS/DDoS, dangling CNAME subdomain takeover indicators, or missing anti-spoofing domain controls (DMARC/SPF) enabling customer phishing or brand impersonation.
  * *Severity Modifier:* Elevate DoS/dangling CNAME/missing DMARC to **HIGH** (or **CRITICAL** for auth/pay/api subdomain takeover).
* **Article 11: Response and Recovery**
  * *Trigger:* Exposed backup servers (e.g., Rsync port 873, exposed FTP), SMB/RDP exposure (ports 445/3389), or CISA KEV vulnerabilities with known ransomware exploitation chains.
  * *Severity Modifier:* Elevate to **CRITICAL**.
* **Article 28: ICT Third-Party Risk Management**
  * *Trigger:* Exposure or vulnerabilities in third-party enterprise vendor appliances (e.g., Citrix Gateways, Fortinet/Pulse Secure VPNs, Cisco ASA, F5 BIG-IP, Palo Alto, Ivanti).
  * *Severity Modifier:* Tag as **HIGH** (Supply Chain Risk), or **CRITICAL** if paired with a CISA KEV CVE.

## 3. NYDFS 23 NYCRR Part 500 (New York Department of Financial Services)
**Scope:** Baseline cybersecurity requirements for financial services institutions.

* **Section 500.12: Multi-Factor Authentication (MFA)**
  * *Trigger:* Exposed Remote Desktop Protocol (RDP - Port 3389), Secure Shell (SSH - Port 22), or enterprise VPN portals lacking explicit MFA enforcement indicators.
  * *Severity Modifier:* Elevate to **CRITICAL**.
* **Section 500.15: Encryption of Nonpublic Information (NPI)**
  * *Trigger:* Data transmission over unencrypted plaintext protocols (e.g., HTTP Port 80 without strict HTTPS redirect, Telnet Port 23, FTP Port 21).
  * *Severity Modifier:* Elevate to **HIGH**.
* **Section 500.16 / Anti-Spoofing Governance:**
  * *Trigger:* Missing or monitor-only DMARC (`p=none`) or missing/permissive SPF (`+all`, `~all`) exposing financial domains to business email compromise and customer phishing.
  * *Severity Modifier:* Elevate missing DMARC/SPF to **HIGH**; weak policy (`p=none` / `~all`) to **MEDIUM**.

## 4. GLBA (Gramm-Leach-Bliley Act - Safeguards Rule)
**Scope:** US financial institutions protecting consumer financial privacy.

* **Access Controls & Information Protection**
  * *Trigger:* Information disclosure vulnerabilities, dangling CNAME subdomain takeover vectors, or misconfigured public services that could leak consumer PII or credentials.
  * *Severity Modifier:* Elevate to **HIGH**.

## 5. Open Banking & API Risk (OWASP API Top 10)
**Scope:** Financial APIs facilitating open banking data exchanges and mobile banking APIs.

* **API1:2023 - Broken Object Level Authorization (BOLA)**
  * *Trigger:* Exposed API endpoints or unauthenticated services discovered during passive enumeration.
  * *Severity Modifier:* Elevate to **HIGH**.
* **API7:2023 - Server Side Request Forgery (SSRF)**
  * *Trigger:* Outdated web-application frameworks vulnerable to SSRF (e.g., Apache `mod_proxy` flaws like CVE-2021-40438), allowing external actors to pivot into internal banking networks.
  * *Severity Modifier:* Elevate to **CRITICAL**.
