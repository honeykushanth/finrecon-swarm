# tests/test_integration.py
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from langchain_core.messages import HumanMessage, SystemMessage

from llm_factory import invoke_llm_with_failover
from tools.infra_tools import profile_ip_internetdb
from tools.osint_tools import inspect_email_dns_posture, lookup_asn_info, resolve_subdomains_to_ips
from tools.vuln_tools import prioritize_and_enrich_cves


class TestFinReconIntegration(unittest.TestCase):
    """Live integration tests against authorized public sandboxes & local Ollama."""

    def test_01_live_passive_dns_email_and_asn(self):
        dns_res = resolve_subdomains_to_ips(["scanme.nmap.org"])
        self.assertIn("45.33.32.156", dns_res["unique_ips"])

        asn_res = lookup_asn_info("45.33.32.156")
        self.assertTrue(asn_res.get("asn", "").startswith("AS"))
        self.assertNotEqual(asn_res.get("org_name"), "Unknown")

        posture = inspect_email_dns_posture("scanme.nmap.org")
        self.assertEqual(posture["domain"], "scanme.nmap.org")
        self.assertIn("dmarc_policy", posture)

    def test_02_live_passive_internetdb(self):
        infra = profile_ip_internetdb("45.33.32.156")
        self.assertEqual(infra["status"], "Success")
        self.assertTrue(len(infra["ports"]) > 0)
        alerts_blob = " ".join(infra["bfsi_port_alerts"])
        self.assertIn("NYDFS", alerts_blob)

    def test_03_live_cisa_kev_epss_and_nvd(self):
        res = prioritize_and_enrich_cves(["CVE-2021-40438"], max_enrich=1)
        self.assertEqual(res["cisa_kev_matches_total"], 1)
        top = res["enriched_top_cves"][0]
        self.assertEqual(top["cve_id"], "CVE-2021-40438")
        self.assertTrue(top["in_cisa_kev"])
        self.assertTrue(top["known_ransomware_dora_11"])
        self.assertTrue(top["older_than_30_days_pci_6_3"])
        self.assertIsNotNone(top["epss_score"])

    def test_04_live_groq_to_ollama_local_failover(self):
        msgs = [
            SystemMessage(content="You are a cybersecurity test agent."),
            HumanMessage(content="Reply with the single word: FAILOVER_OK"),
        ]
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_my_key"}):
            text, provider, warns = invoke_llm_with_failover(msgs, tier="fast", temperature=0.0)
        self.assertIn("Ollama", provider)
        self.assertTrue(len(warns) > 0)
        self.assertTrue(len(text.strip()) > 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
