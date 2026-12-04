# agents/graph.py
from pathlib import Path
import re
from typing import Any, Dict, Generator
from langgraph.graph import END, StateGraph

from agents.nodes import (
    infra_agent_node,
    osint_agent_node,
    report_synthesizer_node,
    supervisor_node,
    vuln_compliance_agent_node,
)
from state_schema import AgentState
from utils.validation import sanitize_target_domain


def _route_from_supervisor(state: AgentState) -> str:
    return state.get("next_node", "FINISH")


def build_finrecon_graph():
    """Compiles the stateful LangGraph multi-agent BFSI reconnaissance swarm."""
    workflow = StateGraph(AgentState)

    workflow.add_node("supervisor", supervisor_node)
    workflow.add_node("osint_agent", osint_agent_node)
    workflow.add_node("infra_agent", infra_agent_node)
    workflow.add_node("vuln_agent", vuln_compliance_agent_node)
    workflow.add_node("report_agent", report_synthesizer_node)

    workflow.set_entry_point("supervisor")

    workflow.add_conditional_edges(
        "supervisor",
        _route_from_supervisor,
        {
            "osint_agent": "osint_agent",
            "infra_agent": "infra_agent",
            "vuln_agent": "vuln_agent",
            "report_agent": "report_agent",
            "FINISH": END,
        },
    )

    workflow.add_edge("osint_agent", "supervisor")
    workflow.add_edge("infra_agent", "supervisor")
    workflow.add_edge("vuln_agent", "supervisor")
    workflow.add_edge("report_agent", "supervisor")

    return workflow.compile()


def create_initial_state(target_domain: str) -> AgentState:
    """Validates/normalizes target_domain and constructs initial AgentState."""
    clean_domain = sanitize_target_domain(target_domain)
    return {
        "target_domain": clean_domain,
        "target_asn": "Unknown",
        "discovered_subdomains": [],
        "resolved_ips": [],
        "subdomain_ip_map": {},
        "expired_certificates": [],
        "asn_details": {},
        "email_dns_posture": {},
        "dangling_cnames": [],
        "infrastructure_map": {},
        "enriched_cves": [],
        "cve_findings": [],
        "risk_metrics": {},
        "final_markdown_report": "",
        "snapshot_path": "",
        "next_node": "osint_agent",
        "execution_log": [],
        "llm_provider_log": [],
        "errors": [],
    }


def stream_finrecon_swarm(
    target_domain: str,
    save_artifacts: bool = True,
    save_history: bool = True,
) -> Generator[Dict[str, Any], None, None]:
    """Yields node-by-node state updates for real-time Streamlit UI streaming."""
    app = build_finrecon_graph()
    initial_state = create_initial_state(target_domain)
    config = {
        "recursion_limit": 20,
        "configurable": {
            "save_artifacts": save_artifacts,
            "save_history": save_history,
        },
    }
    for event in app.stream(initial_state, config=config):
        yield event


def run_finrecon_swarm(
    target_domain: str,
    save_artifacts: bool = True,
    save_history: bool = True,
) -> AgentState:
    """
    Runs the complete autonomous swarm end-to-end and returns the final AgentState.
    Designed for both CLI runs and programmatic batch scanning across multiple targets.
    """
    app = build_finrecon_graph()
    initial_state = create_initial_state(target_domain)
    config = {
        "recursion_limit": 20,
        "configurable": {
            "save_artifacts": save_artifacts,
            "save_history": save_history,
        },
    }
    return app.invoke(initial_state, config=config)


if __name__ == "__main__":
    import sys
    from utils.pdf_exporter import markdown_to_pdf_bytes

    target = sys.argv[1] if len(sys.argv) > 1 else "scanme.nmap.org"
    print(f"\n=== Launching FinRecon-Swarm (Passive BFSI Recon) on: {target} ===\n")
    final_state = run_finrecon_swarm(target, save_artifacts=True, save_history=True)

    # Also write executive PDF alongside Markdown report
    base_dir = Path(__file__).resolve().parent.parent
    reports_dir = base_dir / "reports"
    reports_dir.mkdir(exist_ok=True)
    safe_slug = re.sub(r"[^a-zA-Z0-9._-]", "_", final_state["target_domain"])
    pdf_path = reports_dir / f"{safe_slug}_bfsi_report.pdf"
    pdf_bytes = markdown_to_pdf_bytes(
        final_state.get("final_markdown_report", ""),
        target_domain=final_state["target_domain"],
        risk_metrics=final_state.get("risk_metrics", {}),
        target_asn=final_state.get("target_asn", "Unknown"),
        subdomains_count=len(final_state.get("discovered_subdomains", [])),
        resolved_ips_count=len(final_state.get("resolved_ips", [])),
    )
    pdf_path.write_bytes(pdf_bytes)

    metrics = final_state.get("risk_metrics", {})
    print(
        f"--- RISK SCORE: {metrics.get('risk_score', 0)}/100 "
        f"(Grade {metrics.get('risk_grade', 'A')} - {metrics.get('risk_label', '')}) ---"
    )
    print(f"--- PDF SAVED: reports/{pdf_path.name} ---")
    if final_state.get("snapshot_path"):
        print(f"--- SNAPSHOT SAVED: {final_state['snapshot_path']} ---")

    print("\n--- EXECUTION TRACE ---")
    for line in final_state.get("execution_log", []):
        print(" ", line)

    print("\n--- LLM PROVIDERS USED ---")
    for line in final_state.get("llm_provider_log", []):
        print(" ", line)

    if final_state.get("errors"):
        print("\n--- WARNINGS / ERRORS ---")
        for err in final_state["errors"]:
            print(" ", err)

    print("\n--- REPORT PREVIEW (First 1,200 chars) ---")
    print(final_state.get("final_markdown_report", "")[:1200])
