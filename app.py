# app.py
import json
from pathlib import Path
import re
import altair as alt
import pandas as pd
import streamlit as st

from agents.graph import stream_finrecon_swarm
from batch_runner import (
    DEFAULT_BATCH_DIR,
    aggregate_batch_reports,
    build_benchmark_dataframe,
    load_batch_snapshots,
)
from utils.history import list_scan_snapshots, load_scan_snapshot
from utils.pdf_exporter import markdown_to_pdf_bytes
from utils.risk_scoring import compute_bfsi_risk_metrics
from utils.validation import is_valid_target_domain

st.set_page_config(
    page_title="FinRecon-Swarm | BFSI Agentic Cyber Framework",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Subtle theme-neutral executive styling
st.markdown(
    """
    <style>
    .block-container { padding-top: 1.4rem; }
    [data-testid="stMetric"] {
        background-color: rgba(148, 163, 184, 0.12);
        border: 1px solid rgba(148, 163, 184, 0.28);
        padding: 0.7rem 0.85rem;
        border-radius: 0.6rem;
    }
    .risk-badge-card {
        border-radius: 0.65rem;
        padding: 0.8rem 1rem;
        text-align: center;
        border: 1px solid rgba(148, 163, 184, 0.3);
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _render_sector_benchmark_tab():
    """Renders the Indian BFSI multi-bank passive sector benchmark tab from reports/batch/."""
    st.subheader("Indian BFSI Passive Sector Benchmark (20+ Banks)")
    snapshots = load_batch_snapshots(DEFAULT_BATCH_DIR)
    if not snapshots:
        st.info(
            "No batch benchmark snapshots found yet in `reports/batch/`. "
            "Run the strictly passive batch benchmark CLI to populate sector comparisons:"
        )
        st.code(
            ".\\venv\\Scripts\\python.exe batch_runner.py --input targets_bfsi_india.csv --delay 5 --resume",
            language="powershell",
        )
        return

    df = build_benchmark_dataframe(snapshots)

    # Ensure aggregate CSV/MD/PDF exist or refresh on demand
    csv_path = DEFAULT_BATCH_DIR / "sector_benchmark_summary.csv"
    md_path = DEFAULT_BATCH_DIR / "sector_benchmark_report.md"
    pdf_path = DEFAULT_BATCH_DIR / "sector_benchmark_report.pdf"
    if not (csv_path.exists() and md_path.exists() and pdf_path.exists()):
        aggregate_batch_reports(DEFAULT_BATCH_DIR)

    col_ref, _ = st.columns([1, 3])
    with col_ref:
        if st.button("🔄 Refresh Aggregated Benchmark", width="stretch"):
            aggregate_batch_reports(DEFAULT_BATCH_DIR)
            st.rerun()

    # Sector KPI row
    b1, b2, b3, b4 = st.columns(4)
    avg_score = round(float(df["risk_score"].mean()), 1)
    dmarc_enforced_pct = round(
        100.0 * float(df["dmarc_policy"].isin(["reject", "quarantine"]).sum()) / len(df), 1
    )
    b1.metric("Banks Assessed", len(df))
    b2.metric("Sector Mean Risk Score", f"{avg_score}/100")
    b3.metric("Total CISA KEV Hits", int(df["kev_hits"].sum()))
    b4.metric("DMARC Enforced (%)", f"{dmarc_enforced_pct}%")

    st.divider()

    # Category Comparison Charts (PSU vs. Private vs. RRB vs. Small Finance/Payments)
    cat_summary = []
    for cat, grp in df.groupby("category", sort=True):
        dmarc_pct = round(
            100.0 * float(grp["dmarc_policy"].isin(["reject", "quarantine"]).sum()) / len(grp), 1
        )
        cat_summary.append(
            {
                "Category": cat,
                "Avg Risk Score": round(float(grp["risk_score"].mean()), 1),
                "DMARC Enforced (%)": dmarc_pct,
                "Banks": len(grp),
                "Total KEV Hits": int(grp["kev_hits"].sum()),
                "Total High-EPSS": int(grp["high_epss_count"].sum()),
            }
        )
    cat_df = pd.DataFrame(cat_summary)

    ch_left, ch_right = st.columns(2)
    with ch_left:
        score_chart = (
            alt.Chart(cat_df)
            .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, color="#dc2626")
            .encode(
                y=alt.Y("Category:N", sort="-x"),
                x=alt.X("Avg Risk Score:Q", scale=alt.Scale(domain=[0, 100])),
                tooltip=["Category", "Banks", "Avg Risk Score", "Total KEV Hits", "Total High-EPSS"],
            )
            .properties(height=230, title="Average External Risk Score by Bank Category")
        )
        st.altair_chart(score_chart, width="stretch")

    with ch_right:
        dmarc_chart = (
            alt.Chart(cat_df)
            .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, color="#2563eb")
            .encode(
                y=alt.Y("Category:N", sort="-x"),
                x=alt.X("DMARC Enforced (%):Q", scale=alt.Scale(domain=[0, 100])),
                tooltip=["Category", "Banks", "DMARC Enforced (%)"],
            )
            .properties(height=230, title="DMARC Enforcement (reject/quarantine) by Category")
        )
        st.altair_chart(dmarc_chart, width="stretch")

    st.divider()

    # Download buttons
    d1, d2, d3 = st.columns(3)
    with d1:
        st.download_button(
            label="📊 Download Sector CSV",
            data=csv_path.read_bytes() if csv_path.exists() else df.to_csv(index=False).encode("utf-8"),
            file_name="sector_benchmark_summary.csv",
            mime="text/csv",
            width="stretch",
        )
    with d2:
        st.download_button(
            label="⬇️ Download Sector Markdown",
            data=md_path.read_bytes() if md_path.exists() else b"",
            file_name="sector_benchmark_report.md",
            mime="text/markdown",
            width="stretch",
        )
    with d3:
        st.download_button(
            label="📑 Download Sector PDF",
            data=pdf_path.read_bytes() if pdf_path.exists() else b"",
            file_name="sector_benchmark_report.pdf",
            mime="application/pdf",
            width="stretch",
        )

    st.divider()
    st.subheader("Bank-by-Bank External Risk Leaderboard")
    f_col1, f_col2 = st.columns(2)
    with f_col1:
        cat_filter = st.multiselect(
            "Filter by Bank Category",
            options=sorted(df["category"].unique().tolist()),
            default=sorted(df["category"].unique().tolist()),
        )
    with f_col2:
        grade_filter = st.multiselect(
            "Filter by Risk Grade",
            options=["F", "D", "C", "B", "A"],
            default=["F", "D", "C", "B", "A"],
        )

    view_df = df[df["category"].isin(cat_filter) & df["risk_grade"].isin(grade_filter)]
    st.dataframe(view_df, width="stretch", hide_index=True)


# --- Sidebar Configuration ---
with st.sidebar:
    st.title("🛡️ FinRecon-Swarm")
    st.caption("Autonomous Passive BFSI Reconnaissance & Compliance Framework")
    st.divider()

    st.subheader("🎯 Target Selection")
    preset = st.selectbox(
        "Authorized Test Targets",
        options=["Custom Domain...", "scanme.nmap.org", "example.com"],
        index=1,
    )
    default_domain = "" if preset == "Custom Domain..." else preset
    target_input = st.text_input(
        "Target Root Domain",
        value=default_domain,
        placeholder="e.g., scanme.nmap.org",
    )

    domain_ok, domain_msg_or_clean = is_valid_target_domain(target_input) if target_input.strip() else (False, "")
    if target_input.strip() and not domain_ok:
        st.error(domain_msg_or_clean)

    ethical_confirm = st.checkbox(
        "I confirm this target is authorized for 100% passive OSINT & compliance analysis.",
        value=True,
    )

    launch_btn = st.button(
        "🚀 Launch Agent Swarm",
        type="primary",
        width="stretch",
        disabled=not (ethical_confirm and domain_ok),
    )

    st.divider()
    st.subheader("🗂️ Scan History")
    snapshots = list_scan_snapshots()
    if snapshots:
        snap_options = {
            f"{s['target_domain']} | Grade {s['risk_grade']} ({s['risk_score']}/100) | {s['scanned_at_utc']}": s["path"]
            for s in snapshots
        }
        selected_snap_label = st.selectbox(
            "Load Past Snapshot",
            options=list(snap_options.keys()),
        )
        if st.button("📂 Load Selected Scan", width="stretch"):
            st.session_state.final_state = load_scan_snapshot(snap_options[selected_snap_label])
            st.rerun()
    else:
        st.caption("No saved scan snapshots yet in `reports/history/`.")

    st.divider()
    st.subheader("⚙️ Active Architecture")
    st.markdown(
        """
        - **Orchestrator:** LangGraph (`supervisor` = Deterministic Policy Router)
        - **Primary Reasoning Tier:** Groq `openai/gpt-oss-120b`
        - **Cloud Fast-Tier Fallback:** Groq `openai/gpt-oss-20b`
        - **Local Failover:** Ollama `llama3.1`
        - **Passive Sources:** `crt.sh`, 3-tier DNS/DoH (A, MX, SPF, DMARC, CAA, CNAME), BGPView/`ipinfo.io`, Shodan InternetDB, CISA KEV, FIRST.org EPSS, NVD 2.0/OSV
        - **Compliance KB:** RBI CTRRAF 2026 (`DoS/2026-27/410`), CERT-In, PCI-DSS v4.0, DORA, NYDFS 500, GLBA, OWASP API
        """
    )

# --- Header ---
st.title("FinRecon-Swarm: BFSI Agentic Cybersecurity Command Center")
st.info(
    "**Ethical Guardrail Active:** All agents operate in **100% passive mode** (Certificate Transparency logs, "
    "DNS/DoH trust records, BGP/ASN registries, Shodan InternetDB, CISA KEV, FIRST.org EPSS, and NVD 2.0). "
    "Zero active port scanning or intrusive probing is performed."
)

if "final_state" not in st.session_state:
    st.session_state.final_state = None

# --- Live Swarm Execution ---
if launch_btn and domain_ok:
    clean_target = domain_msg_or_clean
    merged_state = {"target_domain": clean_target}

    node_labels = {
        "supervisor": "🧭 Deterministic Policy Router evaluating state...",
        "osint_agent": "🔍 BFSI Asset & OSINT Mapper querying crt.sh, DNS/Email/CNAME & ASN...",
        "infra_agent": "🛰️ Infrastructure Profiler querying Shodan InternetDB...",
        "vuln_agent": "⚖️ Vulnerability & Compliance Analyst correlating KEV, EPSS, NVD & BFSI KB...",
        "report_agent": "📄 Report Synthesizer drafting CISO-ready BFSI Risk Report...",
    }

    with st.status(f"Executing FinRecon-Swarm on `{clean_target}`...", expanded=True) as status:
        try:
            for event in stream_finrecon_swarm(clean_target, save_artifacts=True, save_history=True):
                for node_name, node_update in event.items():
                    merged_state.update(node_update)
                    st.write(f"**{node_labels.get(node_name, node_name)}**")
                    latest_logs = node_update.get("execution_log", [])
                    if latest_logs:
                        st.caption(latest_logs[-1])

            status.update(
                label=f"✅ Swarm assessment complete for `{clean_target}`!",
                state="complete",
                expanded=False,
            )
            st.session_state.final_state = merged_state
        except Exception as e:
            status.update(label="❌ Swarm execution encountered an error", state="error")
            st.error(f"Execution failed: {str(e)}")

# --- Results Dashboard ---
state = st.session_state.final_state

if state:
    target_domain = state.get("target_domain", "target")
    subdomains = state.get("discovered_subdomains", []) or []
    resolved_ips = state.get("resolved_ips", []) or []
    infra_map = state.get("infrastructure_map", {}) or {}
    findings = state.get("cve_findings", []) or []
    enriched_cves = state.get("enriched_cves", []) or []
    email_posture = state.get("email_dns_posture", {}) or {}
    dangling_cnames = state.get("dangling_cnames", []) or []
    expired_certs = state.get("expired_certificates", []) or []
    report_md = state.get("final_markdown_report", "")

    risk_metrics = state.get("risk_metrics") or compute_bfsi_risk_metrics(
        infrastructure_map=infra_map,
        enriched_cves=enriched_cves,
        cve_findings=findings,
        expired_certificates=expired_certs,
        email_dns_posture=email_posture,
        dangling_cnames=dangling_cnames,
    )

    risk_score = risk_metrics.get("risk_score", 0)
    risk_grade = risk_metrics.get("risk_grade", "A")
    risk_label = risk_metrics.get("risk_label", "Low Exposure")
    grade_bg = (
        "rgba(220, 38, 38, 0.16)"
        if risk_grade in ("F", "D")
        else ("rgba(217, 119, 6, 0.16)" if risk_grade == "C" else "rgba(22, 163, 74, 0.16)")
    )
    grade_fg = "#ef4444" if risk_grade in ("F", "D") else ("#f59e0b" if risk_grade == "C" else "#22c55e")

    col_score, c1, c2, c3, c4, c5 = st.columns([1.4, 1, 1, 1, 1, 1])
    with col_score:
        st.markdown(
            f"""
            <div class="risk-badge-card" style="background:{grade_bg};">
                <div style="font-size:0.75rem; font-weight:700; opacity:0.85;">EXTERNAL RISK SCORE</div>
                <div style="font-size:1.75rem; font-weight:800; color:{grade_fg}; line-height:1.2;">{risk_score}/100 ({risk_grade})</div>
                <div style="font-size:0.8rem; font-weight:600;">{risk_label}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    c1.metric("Prioritized Subdomains", len(subdomains))
    c2.metric("Resolved IPs", len(resolved_ips))
    c3.metric("Exposed Ports", risk_metrics.get("exposed_ports_count", 0))
    c4.metric("CISA KEV Hits", risk_metrics.get("kev_hits", 0))
    c5.metric("Critical Findings", risk_metrics.get("severity_counts", {}).get("CRITICAL", 0))

    with st.expander("Score Methodology & Deterministic Breakdown", expanded=False):
        for item in risk_metrics.get("score_breakdown", []):
            st.write(f"- {item}")

    st.divider()

tab_report, tab_risk, tab_assets, tab_telemetry, tab_benchmark = st.tabs([
    "📄 Executive Report & Export",
    "⚖️ Compliance Risk Register",
    "🛰️ Attack Surface & Email/DNS",
    "🔧 Swarm Telemetry & Failover",
    "📊 Sector Benchmark (Batch)",
])

with tab_report:
    if not state:
        st.markdown(
            """
            ### Ready to Start
            1. Select an authorized test domain in the left sidebar (e.g., `scanme.nmap.org`).
            2. Click **🚀 Launch Agent Swarm** to run the 5-node LangGraph passive reconnaissance pipeline.
            3. Inspect the External Risk Score, Compliance Risk Register, and Email/DNS posture, or open **📊 Sector Benchmark (Batch)** to compare multi-bank results.
            """
        )
    else:
        safe_slug = re.sub(r"[^a-zA-Z0-9._-]", "_", target_domain)
        dl1, dl2, dl3, dl4 = st.columns(4)

        with dl1:
            st.download_button(
                label="⬇️ Markdown (.md)",
                data=report_md.encode("utf-8"),
                file_name=f"{safe_slug}_bfsi_report.md",
                mime="text/markdown",
                width="stretch",
            )

        with dl2:
            pdf_bytes = markdown_to_pdf_bytes(
                report_md,
                target_domain=target_domain,
                risk_metrics=risk_metrics,
                target_asn=state.get("target_asn", "Unknown"),
                subdomains_count=len(subdomains),
                resolved_ips_count=len(resolved_ips),
            )
            st.download_button(
                label="📑 Executive PDF (.pdf)",
                data=pdf_bytes,
                file_name=f"{safe_slug}_bfsi_report.pdf",
                mime="application/pdf",
                width="stretch",
            )

        with dl3:
            csv_rows = []
            for f in findings:
                controls = f.get("violated_controls", [])
                csv_rows.append(
                    {
                        "finding_id": f.get("finding_id", ""),
                        "asset": f.get("asset", ""),
                        "adjusted_severity": f.get("adjusted_severity", ""),
                        "base_cvss": f.get("base_cvss", "N/A"),
                        "epss_score": f.get("epss_score", ""),
                        "epss_percentile": f.get("epss_percentile", ""),
                        "in_cisa_kev": f.get("in_cisa_kev", False),
                        "violated_controls": "; ".join(controls) if isinstance(controls, list) else str(controls),
                        "title": f.get("title", ""),
                        "remediation": f.get("remediation", ""),
                    }
                )
            csv_bytes = pd.DataFrame(csv_rows).to_csv(index=False).encode("utf-8")
            st.download_button(
                label="📊 Risk Register (.csv)",
                data=csv_bytes,
                file_name=f"{safe_slug}_risk_register.csv",
                mime="text/csv",
                width="stretch",
            )

        with dl4:
            json_bytes = json.dumps(state, indent=2, default=str).encode("utf-8")
            st.download_button(
                label="🧾 Full Telemetry (.json)",
                data=json_bytes,
                file_name=f"{safe_slug}_snapshot.json",
                mime="application/json",
                width="stretch",
            )

        st.divider()
        st.markdown(report_md)

with tab_risk:
    if not state:
        st.info("Run or load a target scan to inspect the Compliance Risk Register.")
    else:
        st.subheader("Regulatory & Severity Distribution")
        ch1, ch2 = st.columns(2)

        with ch1:
            sev_counts = risk_metrics.get("severity_counts", {})
            df_sev = pd.DataFrame(
                [
                    {"Severity": k, "Count": int(sev_counts.get(k, 0))}
                    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                ]
            )
            sev_chart = (
                alt.Chart(df_sev)
                .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
                .encode(
                    x=alt.X("Severity:N", sort=["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
                    y=alt.Y("Count:Q", axis=alt.Axis(tickMinStep=1)),
                    color=alt.Color(
                        "Severity:N",
                        scale=alt.Scale(
                            domain=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                            range=["#dc2626", "#ea580c", "#d97706", "#16a34a"],
                        ),
                        legend=None,
                    ),
                    tooltip=["Severity", "Count"],
                )
                .properties(height=230, title="Findings by Adjusted Severity")
            )
            st.altair_chart(sev_chart, width="stretch")

        with ch2:
            fw_counts = risk_metrics.get("framework_counts", {})
            df_fw = pd.DataFrame(
                [{"Framework": k, "Count": int(v)} for k, v in fw_counts.items()]
            )
            if not df_fw.empty:
                fw_chart = (
                    alt.Chart(df_fw)
                    .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, color="#2563eb")
                    .encode(
                        y=alt.Y("Framework:N", sort="-x"),
                        x=alt.X("Count:Q", axis=alt.Axis(tickMinStep=1)),
                        tooltip=["Framework", "Count"],
                    )
                    .properties(height=230, title="Findings by Regulatory Framework")
                )
                st.altair_chart(fw_chart, width="stretch")

        st.divider()
        st.subheader("Prioritized BFSI Regulatory Risk Register")
        if findings:
            rows = []
            for f in findings:
                controls = f.get("violated_controls", [])
                if isinstance(controls, list):
                    controls = ", ".join(controls)
                epss_val = f.get("epss_score")
                epss_str = f"{float(epss_val) * 100:.1f}%" if epss_val is not None else "N/A"
                rows.append(
                    {
                        "Finding ID": f.get("finding_id", "N/A"),
                        "Asset": f.get("asset", target_domain),
                        "Severity": str(f.get("adjusted_severity", "UNKNOWN")).upper(),
                        "Base CVSS": str(f.get("base_cvss", "N/A")),
                        "EPSS (30d)": epss_str,
                        "CISA KEV": "YES" if f.get("in_cisa_kev") else "No",
                        "Regulatory Controls": controls,
                        "Title": f.get("title", ""),
                        "Remediation": f.get("remediation", ""),
                    }
                )
            df_risk = pd.DataFrame(rows)

            sev_filter = st.multiselect(
                "Filter by Adjusted Severity",
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            )
            filtered_df = df_risk[df_risk["Severity"].isin(sev_filter)] if sev_filter else df_risk
            st.dataframe(filtered_df, width="stretch", hide_index=True)
        else:
            st.info("No compliance findings generated for this target.")

with tab_assets:
    if not state:
        st.info("Run or load a target scan to inspect Attack Surface and Email/DNS posture.")
    else:
        st.subheader("Passive Email & DNS Trust Posture (Anti-Spoofing & Takeover)")
        ep1, ep2, ep3, ep4 = st.columns(4)
        ep1.metric("SPF Policy", email_posture.get("spf_policy", "missing"))
        ep2.metric("DMARC Policy", email_posture.get("dmarc_policy", "missing"))
        ep3.metric("CAA Configured", "Yes" if email_posture.get("caa_present") else "No")
        ep4.metric("Dangling CNAMEs", len(dangling_cnames))

        if email_posture.get("issues"):
            for issue in email_posture["issues"]:
                st.warning(issue)
        else:
            st.success("No passive SPF/DMARC/CAA posture gaps detected.")

        if dangling_cnames:
            st.error("Potential Dangling CNAME Subdomain Takeover Indicators:")
            st.dataframe(pd.DataFrame(dangling_cnames), width="stretch", hide_index=True)

        with st.expander("Raw Passive DNS Records (MX / SPF / DMARC / CAA)", expanded=False):
            st.json(email_posture)

        st.divider()
        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("ASN & Network Ownership")
            st.json(state.get("asn_details", {}))
            st.subheader("Discovered Subdomains (BFSI Prioritized)")
            st.write(subdomains)
            if expired_certs:
                st.subheader("Expired Certificate Records (CT Logs)")
                st.dataframe(pd.DataFrame(expired_certs), width="stretch", hide_index=True)

        with col_b:
            st.subheader("Passive Infrastructure Telemetry (InternetDB)")
            if not infra_map:
                st.info("No InternetDB host telemetry returned.")
            for ip, info in infra_map.items():
                with st.expander(
                    f"IP: {ip} — {len(info.get('ports', []))} Ports | {len(info.get('vulns', []))} Raw CVEs",
                    expanded=True,
                ):
                    st.write("**Hostnames:**", info.get("hostnames", []))
                    st.write("**Open Ports:**", info.get("ports", []))
                    st.write("**CPEs:**", info.get("cpes", []))
                    if info.get("bfsi_port_alerts"):
                        st.warning("**BFSI Port Alerts:**\n- " + "\n- ".join(info["bfsi_port_alerts"]))
                    if info.get("supply_chain_cpes"):
                        st.error("**DORA Art. 28 & RBI Para 126 Third-Party Appliances:** " + ", ".join(info["supply_chain_cpes"]))

with tab_telemetry:
    if not state:
        st.info("Run or load a target scan to inspect Swarm Telemetry & LLM Failover logs.")
    else:
        st.subheader("Agent Execution Trace")
        for line in state.get("execution_log", []):
            st.code(line, language="text")

        st.subheader("LLM Provider & Failover Audit Log")
        for line in state.get("llm_provider_log", []):
            if "Groq (" in line:
                st.success(line)
            else:
                st.warning(line)

        if state.get("errors"):
            st.subheader("Warnings / Non-Fatal Errors")
            for err in state["errors"]:
                st.warning(err)
        else:
            st.success("Zero errors or fallbacks triggered during this run.")

with tab_benchmark:
    _render_sector_benchmark_tab()
