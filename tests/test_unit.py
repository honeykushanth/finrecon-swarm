# tests/test_unit.py
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import dns.resolver
from langchain_core.messages import HumanMessage, SystemMessage

import batch_runner
from agents.nodes import (
    _cap_list_with_summary,
    _reconcile_findings,
    sanitize_report_markdown,
    supervisor_node,
)
import llm_factory
from state_schema import canonicalize_control_name, normalize_findings_list
from tools.agent_tools import load_bfsi_compliance_kb
from tools.infra_tools import profile_ip_internetdb, profile_multiple_ips
from tools.osint_tools import (
    check_dangling_cnames,
    enumerate_subdomains_crtsh,
    inspect_email_dns_posture,
    resolve_subdomains_to_ips,
)
import tools.vuln_tools as vuln_tools
from utils.history import list_scan_snapshots, load_scan_snapshot, save_scan_snapshot
from utils.pdf_exporter import markdown_to_pdf_bytes
from utils.risk_scoring import compute_bfsi_risk_metrics
from utils.validation import is_valid_ipv4, is_valid_target_domain, sanitize_target_domain


class TestValidationAndSchemas(unittest.TestCase):
    def test_domain_sanitization_and_rejection(self):
        self.assertEqual(
            sanitize_target_domain("HTTPS://ScanMe.Nmap.Org:443/path?x=1."),
            "scanme.nmap.org",
        )
        for bad in ("", "   ", "45.33.32.156", "localhost", "intranet.local", "not_a_domain"):
            ok, msg = is_valid_target_domain(bad)
            self.assertFalse(ok, f"Expected '{bad}' to be rejected, got {msg}")
        self.assertTrue(is_valid_ipv4("45.33.32.156"))
        self.assertFalse(is_valid_ipv4("0.0.0.0"))
        self.assertFalse(is_valid_ipv4("not-an-ip"))

    def test_pydantic_finding_normalization(self):
        raw = [
            {
                "finding_id": "CVE-2021-40438",
                "base_cvss": 9.0,
                "adjusted_severity": "crit",
                "violated_controls": "PCI-DSS Req 6.3, DORA Art. 11",
            },
            "invalid-non-dict",
        ]
        normalized = normalize_findings_list(raw)
        self.assertEqual(len(normalized), 1)
        self.assertEqual(normalized[0]["adjusted_severity"], "CRITICAL")
        self.assertEqual(normalized[0]["base_cvss"], "9.0")
        self.assertEqual(normalized[0]["violated_controls"], ["PCI-DSS Req 6.3", "DORA Art. 11"])

    def test_canonicalize_control_name(self):
        self.assertEqual(canonicalize_control_name("PCI-DSS 4.2"), "PCI-DSS Req 4.2")
        self.assertEqual(canonicalize_control_name("PCI DSS 6.3"), "PCI-DSS Req 6.3")
        self.assertEqual(canonicalize_control_name("DORA Art 28"), "DORA Art. 28")
        self.assertEqual(canonicalize_control_name("DORA Article 9"), "DORA Art. 9")
        self.assertEqual(canonicalize_control_name("RBI Para 140"), "RBI 2026 Para 140")
        self.assertEqual(canonicalize_control_name("RBI Para 126"), "RBI 2026 Para 126")
        self.assertEqual(canonicalize_control_name("NYDFS 500.15"), "NYDFS Sec 500.15")


class TestComplianceKBAndRouter(unittest.TestCase):
    def test_compliance_kb_integrity(self):
        kb = load_bfsi_compliance_kb.invoke({})
        for marker in (
            "PCI-DSS", "DORA", "NYDFS", "GLBA", "OWASP API",
            "EPSS", "DMARC", "RBI/DoS/2026-27/410", "CERT-In",
            "Para 49", "Para 98", "Para 126", "Para 140",
        ):
            self.assertIn(marker, kb)

    def test_deterministic_supervisor_routing(self):
        s0 = {"target_domain": "scanme.nmap.org", "execution_log": []}
        self.assertEqual(supervisor_node(s0)["next_node"], "osint_agent")

        s1 = {
            "target_domain": "scanme.nmap.org",
            "resolved_ips": ["45.33.32.156"],
            "execution_log": ["[OSINT] done"],
        }
        self.assertEqual(supervisor_node(s1)["next_node"], "infra_agent")

        s2 = {
            "target_domain": "scanme.nmap.org",
            "resolved_ips": ["45.33.32.156"],
            "infrastructure_map": {"45.33.32.156": {"ports": [22]}},
            "execution_log": ["[OSINT] done", "[INFRA] done"],
        }
        self.assertEqual(supervisor_node(s2)["next_node"], "vuln_agent")

        s3 = {
            "target_domain": "scanme.nmap.org",
            "resolved_ips": ["45.33.32.156"],
            "infrastructure_map": {"45.33.32.156": {"ports": [22]}},
            "execution_log": ["[OSINT] done", "[INFRA] done", "[VULN] done"],
        }
        self.assertEqual(supervisor_node(s3)["next_node"], "report_agent")


class TestPassiveOsintAndInfra(unittest.TestCase):
    @patch("tools.osint_tools._resolve_via_doh", return_value=(["93.184.216.34"], 0))
    @patch("tools.osint_tools.socket.getaddrinfo", side_effect=OSError("blocked"))
    @patch("tools.osint_tools.dns.resolver.Resolver.resolve", side_effect=dns.resolver.Timeout())
    def test_dns_doh_fallback(self, _mock_dns, _mock_sock, _mock_doh):
        res = resolve_subdomains_to_ips(["example.com", "api.example.com"])
        self.assertEqual(res["unique_ips"], ["93.184.216.34"])
        self.assertEqual(res["errors"], [])

    @patch("tools.osint_tools._query_dns_records")
    def test_email_dns_posture_gaps(self, mock_query):
        def side_effect(name, rtype):
            if rtype == "MX":
                return (["10 mail.bank.test"], False)
            if rtype == "TXT" and not name.startswith("_dmarc."):
                return (["v=spf1 include:_spf.bank.test ~all"], False)
            if rtype == "TXT" and name.startswith("_dmarc."):
                return ([], True)
            if rtype == "CAA":
                return ([], False)
            return ([], False)

        mock_query.side_effect = side_effect
        posture = inspect_email_dns_posture("bank.test")
        self.assertFalse(posture["dmarc_present"])
        self.assertEqual(posture["spf_policy"], "softfail (~all)")
        self.assertFalse(posture["caa_present"])
        self.assertEqual(len(posture["issues"]), 3)

    @patch("tools.osint_tools._query_dns_records")
    def test_dangling_cname_detection(self, mock_query):
        def side_effect(name, rtype):
            if name == "old.bank.test" and rtype == "CNAME":
                return (["retired-app.cloud.invalid"], False)
            if name == "retired-app.cloud.invalid" and rtype in ("A", "AAAA"):
                return ([], True)  # NXDOMAIN
            if name == "live.bank.test" and rtype == "CNAME":
                return (["active.cdn.net"], False)
            if name == "active.cdn.net" and rtype == "A":
                return (["1.2.3.4"], False)
            return ([], False)

        mock_query.side_effect = side_effect
        cnames = check_dangling_cnames(["old.bank.test", "live.bank.test"])
        self.assertEqual(len(cnames), 1)
        self.assertEqual(cnames[0]["subdomain"], "old.bank.test")
        self.assertEqual(cnames[0]["cname_target"], "retired-app.cloud.invalid")

    @patch("tools.infra_tools.get_http_session")
    def test_internetdb_alerts_and_supply_chain(self, mock_get_sess):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "ports": [22, 443, 5432],
            "cpes": ["cpe:2.3:o:fortinet:fortios:7.0:*:*:*:*:*:*:*"],
            "vulns": ["CVE-2021-40438"],
            "hostnames": ["vpn.bank.test"],
            "tags": [],
        }
        mock_sess = MagicMock()
        mock_sess.get.return_value = mock_resp
        mock_get_sess.return_value = mock_sess

        multi = profile_multiple_ips(["45.33.32.156"])
        info = multi["45.33.32.156"]
        self.assertEqual(info["status"], "Success")
        self.assertTrue(any("5432" in a for a in info["bfsi_port_alerts"]))
        self.assertEqual(len(info["supply_chain_cpes"]), 1)

    @patch("tools.osint_tools.get_http_session")
    def test_crtsh_ignores_renewed_certificates(self, mock_get_sess):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = [
            # Renewed domain: one old expired cert + one valid 2029 cert -> NOT expired
            {"name_value": "bank.test", "not_after": "2022-01-01T00:00:00", "issuer_name": "OldCA"},
            {"name_value": "bank.test", "not_after": "2029-12-31T00:00:00", "issuer_name": "NewCA"},
            # Truly unrenewed subdomain -> SHOULD be flagged
            {"name_value": "legacy.bank.test", "not_after": "2023-05-01T00:00:00", "issuer_name": "OldCA"},
        ]
        mock_sess = MagicMock()
        mock_sess.get.return_value = mock_resp
        mock_get_sess.return_value = mock_sess

        res = enumerate_subdomains_crtsh("bank.test")
        expired_subs = [c["subdomain"] for c in res["expired_certificates_sample"]]
        self.assertNotIn("bank.test", expired_subs)
        self.assertEqual(expired_subs, ["legacy.bank.test"])


class TestVulnEnrichmentAndScoring(unittest.TestCase):
    def setUp(self):
        vuln_tools._KEV_CACHE = None

    def test_epss_chunking_over_130_cves(self):
        cves = [f"CVE-2024-{10000 + i}" for i in range(135)]
        chunks = vuln_tools._chunk_cves_for_epss(cves)
        self.assertGreaterEqual(len(chunks), 3)
        for chunk in chunks:
            self.assertLessEqual(len(chunk), 50)
            self.assertLess(len(",".join(chunk)), 1650)

    @patch("tools.vuln_tools.time.sleep", return_value=None)
    @patch("tools.vuln_tools.get_http_session")
    def test_kev_epss_and_nvd_to_osv_fallback(self, mock_get_sess, _mock_sleep):
        def fake_get(url, params=None, timeout=10):
            resp = MagicMock()
            if "known_exploited_vulnerabilities" in url:
                resp.status_code = 200
                resp.json.return_value = {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2021-40438",
                            "vendorProject": "Apache",
                            "product": "HTTP Server",
                            "knownRansomwareCampaignUse": "Known",
                        }
                    ]
                }
                return resp
            if "api.first.org" in url:
                resp.status_code = 200
                resp.json.return_value = {
                    "data": [
                        {"cve": "CVE-2021-40438", "epss": "0.9712", "percentile": "0.999"},
                        {"cve": "CVE-2024-99999", "epss": "0.6200", "percentile": "0.980"},
                    ]
                }
                return resp
            if "services.nvd.nist.gov" in url:
                resp.status_code = 429  # force OSV fallback
                return resp
            if "api.osv.dev" in url:
                resp.status_code = 200
                resp.json.return_value = {
                    "published": "2021-09-16T00:00:00Z",
                    "summary": "Apache mod_proxy SSRF",
                }
                return resp
            resp.status_code = 404
            return resp

        mock_sess = MagicMock()
        mock_sess.get.side_effect = fake_get
        mock_get_sess.return_value = mock_sess

        res = vuln_tools.prioritize_and_enrich_cves(
            ["CVE-2024-99999", "CVE-2021-40438"], max_enrich=2
        )
        self.assertEqual(res["cisa_kev_matches_total"], 1)
        self.assertEqual(res["high_epss_count"], 2)
        first = res["enriched_top_cves"][0]
        self.assertEqual(first["cve_id"], "CVE-2021-40438")
        self.assertEqual(first["source"], "OSV.dev (Fallback)")
        self.assertAlmostEqual(first["epss_score"], 0.9712)
        self.assertTrue(first["older_than_30_days_pci_6_3"])

    def test_deterministic_risk_score_and_reconciliation(self):
        infra = {
            "45.33.32.156": {
                "ports": [22, 80],
                "bfsi_port_alerts": ["Port 22: SSH", "Port 80: HTTP"],
                "supply_chain_cpes": [],
                "vulns": ["CVE-2021-40438"],
            }
        }
        enriched = [
            {
                "cve_id": "CVE-2021-40438",
                "cvss_score": "9.0",
                "severity": "CRITICAL",
                "in_cisa_kev": True,
                "known_ransomware_dora_11": True,
                "epss_score": 0.97,
                "epss_percentile": 99.9,
                "description": "Apache SSRF",
            }
        ]
        email_posture = {"dmarc_present": False, "dmarc_policy": "missing", "spf_policy": "missing", "issues": ["Missing DMARC"]}
        dangling = [{"subdomain": "old.scanme.nmap.org", "cname_target": "dead.example", "reason": "NXDOMAIN"}]

        # Simulate LLM omitting everything except 1 item
        reconciled = _reconcile_findings(
            llm_findings=[{"finding_id": "CVE-2021-40438", "adjusted_severity": "LOW"}],
            target_domain="scanme.nmap.org",
            infra_map=infra,
            enriched_cves=enriched,
            expired_certificates=[],
            email_dns_posture=email_posture,
            dangling_cnames=dangling,
        )
        ids = {f["finding_id"] for f in reconciled}
        self.assertIn("CVE-2021-40438", ids)
        self.assertIn("PORT-22", ids)
        self.assertIn("PORT-80", ids)
        self.assertIn("DNS-EMAIL-TRUST", ids)
        # Guardrail should elevate KEV CVE back to CRITICAL
        kev_item = next(f for f in reconciled if f["finding_id"] == "CVE-2021-40438")
        self.assertEqual(kev_item["adjusted_severity"], "CRITICAL")

        metrics = compute_bfsi_risk_metrics(infra, enriched, reconciled, [], email_posture, dangling)
        self.assertGreaterEqual(metrics["risk_score"], 75)
        self.assertIn(metrics["risk_grade"], ("D", "F"))
        self.assertGreater(metrics["framework_counts"].get("RBI 2026 & CERT-In", 0), 0)

    def test_tailored_caa_only_remediation_and_supply_chain_dedup(self):
        infra = {
            "10.0.0.1": {
                "ports": [443],
                "bfsi_port_alerts": [],
                "supply_chain_cpes": ["cpe:2.3:o:fortinet:fortios:7.0:*:*:*:*:*:*:*"],
                "vulns": [],
            }
        }
        email_posture = {
            "dmarc_present": True,
            "dmarc_policy": "reject",
            "spf_present": True,
            "spf_policy": "strict (-all)",
            "caa_present": False,
            "issues": ["Missing CAA DNS record - no CA issuance restriction configured"],
        }
        llm_findings = [
            {
                "finding_id": "THIRD-PARTY-FW",
                "asset": "10.0.0.1",
                "title": "Exposed Fortinet Firewall",
                "adjusted_severity": "HIGH",
                "violated_controls": ["DORA Art 28", "RBI Para 126"],
            }
        ]
        reconciled = _reconcile_findings(
            llm_findings=llm_findings,
            target_domain="bank.test",
            infra_map=infra,
            enriched_cves=[],
            expired_certificates=[],
            email_dns_posture=email_posture,
            dangling_cnames=[],
        )
        # Should NOT duplicate supply-chain CPE finding for 10.0.0.1
        supply_findings = [f for f in reconciled if "forti" in f["title"].lower() or "supply" in f["finding_id"].lower()]
        self.assertEqual(len(supply_findings), 1)
        # DNS finding should ONLY recommend CAA, not SPF/DMARC
        caa_finding = next(f for f in reconciled if f["finding_id"] == "DNS-CAA-MISSING")
        self.assertIn("CAA", caa_finding["remediation"])
        self.assertNotIn("DMARC", caa_finding["remediation"])
        self.assertNotIn("SPF", caa_finding["remediation"])


class TestFailoverPdfAndHistory(unittest.TestCase):
    @patch("llm_factory.ChatOllama")
    @patch("llm_factory.ChatGroq")
    def test_groq_to_fast_fallback_and_ollama_chain(self, mock_groq_cls, mock_ollama_cls):
        # Primary 120b fails with 429, secondary 20b fails with timeout -> Ollama succeeds
        groq_instance = MagicMock()
        groq_instance.invoke.side_effect = [
            RuntimeError("Error code: 429 rate_limit_exceeded"),
            RuntimeError("Timeout"),
        ]
        mock_groq_cls.return_value = groq_instance

        ollama_instance = MagicMock()
        ollama_instance.invoke.return_value = SimpleNamespace(content='{"findings": []}')
        mock_ollama_cls.return_value = ollama_instance

        msgs = [SystemMessage(content="sys"), HumanMessage(content="usr")]
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_valid_mock_key_123"}):
            text, provider, warns = llm_factory.invoke_llm_with_failover(
                msgs, tier="reasoning", json_mode=True
            )

        self.assertIn("Ollama", provider)
        self.assertEqual(len(warns), 2)
        self.assertEqual(text, '{"findings": []}')

    @patch("llm_factory.ChatOllama")
    @patch("llm_factory.ChatGroq")
    def test_truncated_response_triggers_failover(self, mock_groq_cls, mock_ollama_cls):
        groq_instance = MagicMock()
        groq_instance.invoke.side_effect = [
            SimpleNamespace(content="# Truncated", response_metadata={"finish_reason": "length"}),
            SimpleNamespace(content="Too short", response_metadata={"finish_reason": "stop"}),
        ]
        mock_groq_cls.return_value = groq_instance

        ollama_instance = MagicMock()
        ollama_instance.invoke.return_value = SimpleNamespace(
            content="## 1. Summary\nComplete report content",
            response_metadata={"done_reason": "stop"},
        )
        mock_ollama_cls.return_value = ollama_instance

        msgs = [SystemMessage(content="sys"), HumanMessage(content="usr")]
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_valid_mock_key_123"}):
            text, provider, warns = llm_factory.invoke_llm_with_failover(
                msgs, tier="reasoning", validator=lambda s: "## 1." in s and len(s) > 20
            )
        self.assertIn("Ollama", provider)
        self.assertEqual(len(warns), 2)
        self.assertIn("Complete report content", text)

    def test_markdown_sanitization_and_executive_pdf(self):
        dirty_md = (
            "# FinRecon-Swarm Report\n\n"
            "**Target Entity:** scanme.nmap.org  \n"
            "**Assessment Date:** 2024-01-01  \n"
            "## 1. Executive Summary\nRisk score\u2014high.\n\n"
            "| Finding | Asset | Severity | CVSS | EPSS | KEV | Controls | Remediation |\n"
            "|---|---|---|---|---|---|---|---|\n"
            "| CVE-2021-40438 | 45.33.32.156 | CRITICAL | 9.0 | 97.1% | YES | PCI-DSS 6.3<br>DORA Art. 11 | "
            "Patch cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:* and https://httpd.apache.org/security/vulnerabilities_24.html |\n"
        )
        cleaned = sanitize_report_markdown(dirty_md, expected_date="2026-12-05 00:00 UTC")
        self.assertNotIn("<br>", cleaned)
        self.assertNotIn("\u2014", cleaned)
        self.assertIn("**Assessment Date:** 2026-12-05 00:00 UTC", cleaned)
        self.assertNotIn("2024-01-01", cleaned)

        metrics = {
            "risk_score": 82,
            "risk_grade": "F",
            "risk_label": "Critical Exposure",
            "exposed_ports_count": 4,
            "kev_hits": 1,
            "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        }
        pdf_bytes = markdown_to_pdf_bytes(
            cleaned,
            target_domain="scanme.nmap.org",
            risk_metrics=metrics,
            target_asn="AS63949 (Akamai/Linode)",
            subdomains_count=1,
            resolved_ips_count=1,
        )
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 2000)

        landscape_pdf = markdown_to_pdf_bytes(
            cleaned,
            target_domain="Indian BFSI Benchmark (3 Banks)",
            risk_metrics=metrics,
            orientation="L",
        )
        self.assertTrue(landscape_pdf.startswith(b"%PDF-"))
        self.assertGreater(len(landscape_pdf), 2000)

    def test_pdf_tall_3000_char_table_cell_does_not_crash(self):
        huge_hostnames = ", ".join(f"cdn-edge-node-{i}.aubank.in" for i in range(120))
        self.assertGreater(len(huge_hostnames), 3000)
        md_with_huge_cell = (
            "# FinRecon-Swarm Report\n\n"
            "## 3. Exposed Attack Surface\n"
            "| IP Address | Hostnames | Open Ports | Alerts |\n"
            "|---|---|---|---|\n"
            f"| 104.18.194.66 | {huge_hostnames} | 80, 443 | Port 80 HTTP |\n"
        )
        pdf_bytes = markdown_to_pdf_bytes(md_with_huge_cell, target_domain="aubank.in")
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 1500)

        capped_hosts = _cap_list_with_summary([f"h{i}.aubank.in" for i in range(25)], 6)
        self.assertEqual(len(capped_hosts), 7)
        self.assertEqual(capped_hosts[-1], "... (+19 more)")

    def test_scan_history_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            hist_dir = Path(tmpdir)
            sample_state = {
                "target_domain": "scanme.nmap.org",
                "target_asn": "AS63949",
                "risk_metrics": {"risk_score": 80, "risk_grade": "F"},
                "final_markdown_report": "# Report",
            }
            saved = save_scan_snapshot(sample_state, history_dir=hist_dir)
            self.assertTrue(saved.exists())

            listed = list_scan_snapshots(history_dir=hist_dir)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["target_domain"], "scanme.nmap.org")

            loaded = load_scan_snapshot(saved)
            self.assertEqual(loaded["risk_metrics"]["risk_grade"], "F")


class TestBatchRunnerAndTargets(unittest.TestCase):
    def test_indian_bfsi_targets_csv_valid_and_balanced(self):
        csv_path = ROOT_DIR / "targets_bfsi_india.csv"
        self.assertTrue(csv_path.exists())
        targets = batch_runner.load_targets_csv(csv_path)
        self.assertGreaterEqual(len(targets), 20)
        categories = {t["category"] for t in targets}
        self.assertEqual(len(categories), 4)
        for t in targets:
            ok, _ = is_valid_target_domain(t["domain"])
            self.assertTrue(ok, f"Invalid target domain in CSV: {t}")

    @patch("batch_runner.run_finrecon_swarm")
    def test_batch_runner_resume_and_aggregation(self, mock_run_swarm):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            csv_file = tmp / "targets.csv"
            csv_file.write_text(
                "bank_name,domain,category\n"
                "Bank One,bankone.test,Public Sector Bank\n"
                "Bank Two,banktwo.test,Private Sector Bank\n",
                encoding="utf-8",
            )
            out_dir = tmp / "batch"
            out_dir.mkdir()
            # Pre-seed Bank One snapshot so --resume skips it
            (out_dir / "bankone.test_snapshot.json").write_text(
                '{"target_domain":"bankone.test","bank_name":"Bank One","category":"Public Sector Bank",'
                '"risk_metrics":{"risk_score":20,"risk_grade":"B","risk_label":"Guarded Exposure","exposed_ports_count":1,"kev_hits":0,"high_epss_count":0,"severity_counts":{"CRITICAL":0,"HIGH":1}},'
                '"email_dns_posture":{"dmarc_policy":"reject","spf_policy":"strict (-all)","caa_present":true},'
                '"cve_findings":[{"violated_controls":["RBI 2026 Para 140"]}]}',
                encoding="utf-8",
            )

            mock_run_swarm.return_value = {
                "target_domain": "banktwo.test",
                "target_asn": "AS12345",
                "discovered_subdomains": ["banktwo.test"],
                "resolved_ips": ["1.2.3.4"],
                "email_dns_posture": {"dmarc_policy": "missing", "spf_policy": "missing", "caa_present": False},
                "dangling_cnames": [],
                "cve_findings": [{"violated_controls": ["RBI 2026 Paras 175-190", "PCI-DSS Req 6.3"]}],
                "risk_metrics": {
                    "risk_score": 75,
                    "risk_grade": "D",
                    "risk_label": "High Exposure",
                    "exposed_ports_count": 3,
                    "kev_hits": 1,
                    "high_epss_count": 2,
                    "severity_counts": {"CRITICAL": 1, "HIGH": 2},
                },
                "final_markdown_report": "# Bank Two Report\n\n## 1. Executive Summary\nTest.\n",
                "errors": [],
            }

            summary = batch_runner.run_batch_benchmark(
                input_csv=csv_file,
                output_dir=out_dir,
                delay_seconds=0.0,
                resume=True,
            )
            self.assertEqual(summary["skipped_resume"], 1)
            self.assertEqual(summary["completed_now"], 1)
            self.assertEqual(summary["banks_count"], 2)
            self.assertEqual(mock_run_swarm.call_count, 1)
            self.assertTrue((out_dir / "sector_benchmark_summary.csv").exists())
            self.assertTrue((out_dir / "sector_benchmark_report.md").exists())
            pdf_bytes = (out_dir / "sector_benchmark_report.pdf").read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
