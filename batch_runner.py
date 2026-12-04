# batch_runner.py
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional

import pandas as pd

from agents.graph import run_finrecon_swarm
from state_schema import canonicalize_control_name
from utils.logging_config import get_logger
from utils.pdf_exporter import markdown_to_pdf_bytes
from utils.validation import sanitize_target_domain

logger = get_logger(__name__)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_TARGETS_CSV = BASE_DIR / "targets_bfsi_india.csv"
DEFAULT_BATCH_DIR = BASE_DIR / "reports" / "batch"


def _slugify(domain: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", domain.strip().lower())


def load_targets_csv(csv_path: Path) -> List[Dict[str, str]]:
    """Loads and validates target banks from a CSV with columns bank_name,domain,category."""
    targets: List[Dict[str, str]] = []
    with Path(csv_path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"bank_name", "domain", "category"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise ValueError(f"CSV must contain columns {sorted(required)}")

        for row in reader:
            raw_domain = (row.get("domain") or "").strip()
            if not raw_domain:
                continue
            clean_domain = sanitize_target_domain(raw_domain)
            targets.append(
                {
                    "bank_name": (row.get("bank_name") or clean_domain).strip(),
                    "domain": clean_domain,
                    "category": (row.get("category") or "Uncategorized").strip(),
                }
            )
    return targets


def load_batch_snapshots(batch_dir: Path = DEFAULT_BATCH_DIR) -> List[Dict[str, Any]]:
    """Loads all *_snapshot.json files from the batch output directory."""
    target_dir = Path(batch_dir)
    if not target_dir.exists():
        return []

    snapshots: List[Dict[str, Any]] = []
    for path in sorted(target_dir.glob("*_snapshot.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("target_domain"):
                snapshots.append(data)
        except Exception as exc:
            logger.warning("Skipping unreadable snapshot %s: %s", path.name, exc)
    return snapshots


def _extract_top_rbi_pci_controls(findings: List[Dict[str, Any]], limit: int = 3) -> str:
    counter: Counter[str] = Counter()
    for f in findings or []:
        for ctrl in f.get("violated_controls", []) or []:
            c_str = canonicalize_control_name(str(ctrl))
            low = c_str.lower()
            if any(tok in low for tok in ("rbi", "pci", "cert-in", "dora", "nydfs")):
                counter[c_str] += 1
    if not counter:
        return "None"
    return "; ".join(f"{name} ({cnt})" for name, cnt in counter.most_common(limit))


def build_benchmark_dataframe(snapshots: List[Dict[str, Any]]) -> pd.DataFrame:
    """Converts loaded batch snapshots into a clean sector benchmark DataFrame."""
    rows: List[Dict[str, Any]] = []
    for snap in snapshots:
        metrics = snap.get("risk_metrics", {}) or {}
        sev_counts = metrics.get("severity_counts", {}) or {}
        email_posture = snap.get("email_dns_posture", {}) or {}
        findings = snap.get("cve_findings", []) or []

        rows.append(
            {
                "bank_name": snap.get("bank_name") or snap.get("target_domain", "Unknown"),
                "domain": snap.get("target_domain", ""),
                "category": snap.get("category") or "Uncategorized",
                "scanned_at_utc": snap.get("scanned_at_utc", ""),
                "target_asn": snap.get("target_asn", "Unknown"),
                "risk_score": int(metrics.get("risk_score", 0)),
                "risk_grade": str(metrics.get("risk_grade", "A")),
                "risk_label": str(metrics.get("risk_label", "Low Exposure")),
                "subdomains_count": len(snap.get("discovered_subdomains", []) or []),
                "resolved_ips_count": len(snap.get("resolved_ips", []) or []),
                "exposed_ports_count": int(metrics.get("exposed_ports_count", 0)),
                "kev_hits": int(metrics.get("kev_hits", 0)),
                "high_epss_count": int(metrics.get("high_epss_count", 0)),
                "critical_findings": int(sev_counts.get("CRITICAL", 0)),
                "high_findings": int(sev_counts.get("HIGH", 0)),
                "dmarc_policy": str(email_posture.get("dmarc_policy", "missing")),
                "spf_policy": str(email_posture.get("spf_policy", "missing")),
                "caa_present": bool(email_posture.get("caa_present", False)),
                "dangling_cnames_count": len(snap.get("dangling_cnames", []) or []),
                "top_rbi_pci_violations": _extract_top_rbi_pci_controls(findings),
                "error_count": len(snap.get("errors", []) or []),
            }
        )

    df = pd.DataFrame(rows)
    if not df.empty:
        df = df.sort_values(by=["risk_score", "kev_hits", "bank_name"], ascending=[False, False, True])
    return df


def aggregate_batch_reports(batch_dir: Path = DEFAULT_BATCH_DIR) -> Dict[str, Any]:
    """
    Aggregates all per-bank JSON snapshots in `batch_dir` into:
      - sector_benchmark_summary.csv
      - sector_benchmark_report.md
      - sector_benchmark_report.pdf
    """
    target_dir = Path(batch_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    snapshots = load_batch_snapshots(target_dir)
    df = build_benchmark_dataframe(snapshots)

    csv_path = target_dir / "sector_benchmark_summary.csv"
    md_path = target_dir / "sector_benchmark_report.md"
    pdf_path = target_dir / "sector_benchmark_report.pdf"

    if df.empty:
        csv_path.write_text("", encoding="utf-8")
        empty_md = "# FinRecon-Swarm: Indian BFSI Sector Benchmark Report\n\nNo batch snapshots available yet.\n"
        md_path.write_text(empty_md, encoding="utf-8")
        pdf_path.write_bytes(markdown_to_pdf_bytes(empty_md, target_domain="Indian BFSI Sector"))
        return {"banks_count": 0, "csv_path": str(csv_path), "md_path": str(md_path), "pdf_path": str(pdf_path)}

    df.to_csv(csv_path, index=False, encoding="utf-8")

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    avg_score = round(float(df["risk_score"].mean()), 1)
    total_kevs = int(df["kev_hits"].sum())
    total_high_epss = int(df["high_epss_count"].sum())
    dmarc_enforced_pct = round(
        100.0 * float(df["dmarc_policy"].isin(["reject", "quarantine"]).sum()) / len(df), 1
    )
    spf_strict_pct = round(
        100.0 * float((df["spf_policy"] == "strict (-all)").sum()) / len(df), 1
    )

    # Category comparison table
    cat_rows = []
    for cat, grp in df.groupby("category", sort=True):
        enforced = int(grp["dmarc_policy"].isin(["reject", "quarantine"]).sum())
        cat_rows.append(
            {
                "Category": cat,
                "Banks": len(grp),
                "Avg Risk Score": round(float(grp["risk_score"].mean()), 1),
                "Max Risk Score": int(grp["risk_score"].max()),
                "Total KEV Hits": int(grp["kev_hits"].sum()),
                "Total High-EPSS": int(grp["high_epss_count"].sum()),
                "DMARC Enforced": f"{enforced}/{len(grp)} ({round(100.0 * enforced / len(grp), 0):.0f}%)",
            }
        )
    cat_df = pd.DataFrame(cat_rows).sort_values(by="Avg Risk Score", ascending=False)

    # Top global control violations across all snapshots (canonicalized)
    global_ctrl_counter: Counter[str] = Counter()
    for snap in snapshots:
        for f in snap.get("cve_findings", []) or []:
            for c in f.get("violated_controls", []) or []:
                canon = canonicalize_control_name(str(c))
                if canon:
                    global_ctrl_counter[canon] += 1

    present_categories = sorted(df["category"].dropna().unique().tolist())
    cat_summary_label = ", ".join(present_categories) if present_categories else "Uncategorized"

    lines = [
        "# FinRecon-Swarm: Indian BFSI Passive Sector Benchmark Report",
        f"**Benchmark Date:** {now_str}  ",
        f"**Banks Assessed:** {len(df)} | **Sector Mean Risk Score:** {avg_score}/100  ",
        "**Scope:** 100% Passive OSINT (CT Logs, DNS/DoH, Shodan InternetDB, CISA KEV, FIRST.org EPSS, NVD 2.0) | **Compliance Baseline:** RBI CTRRAF 2026 (`RBI/DoS/2026-27/410`), CERT-In, PCI-DSS v4.0, DORA",
        "",
        "---",
        "",
        "## 1. Executive Sector Summary",
        (
            f"Across **{len(df)}** Indian banking domains spanning {cat_summary_label}, "
            f"the mean External Risk Score is **{avg_score}/100**. "
            f"Passive telemetry identified **{total_kevs} CISA KEV** active exploitation hit(s) and **{total_high_epss} high-EPSS (>=50%)** CVE(s). "
            f"Anti-phishing DNS enforcement stands at **{dmarc_enforced_pct}%** for DMARC (`p=reject`/`quarantine`) and **{spf_strict_pct}%** for strict SPF (`-all`)."
        ),
        "",
        "## 2. Category Comparison (PSU vs. Private vs. RRB vs. Small Finance/Payments)",
        "| Category | Banks | Avg Risk Score | Max Risk Score | Total KEV Hits | Total High-EPSS | DMARC Enforced |",
        "|---|---|---|---|---|---|---|",
    ]
    for _, crow in cat_df.iterrows():
        lines.append(
            f"| {crow['Category']} | {crow['Banks']} | {crow['Avg Risk Score']} | {crow['Max Risk Score']} | "
            f"{crow['Total KEV Hits']} | {crow['Total High-EPSS']} | {crow['DMARC Enforced']} |"
        )

    lines.extend(
        [
            "",
            "## 3. Bank-by-Bank External Risk Leaderboard",
            "| Bank Name | Domain | Category | Score | Grade | Ports | KEV | High-EPSS | DMARC | SPF | Top Regulatory Controls |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for _, row in df.iterrows():
        lines.append(
            f"| {row['bank_name']} | {row['domain']} | {row['category']} | {row['risk_score']} | {row['risk_grade']} | "
            f"{row['exposed_ports_count']} | {row['kev_hits']} | {row['high_epss_count']} | "
            f"{row['dmarc_policy']} | {row['spf_policy']} | {row['top_rbi_pci_violations']} |"
        )

    lines.extend(
        [
            "",
            "## 4. Most Frequent Regulatory Control Gaps (RBI 2026 / PCI-DSS / CERT-In)",
            "| Regulatory Control | Total Findings Across Sector |",
            "|---|---|",
        ]
    )
    for ctrl, count in global_ctrl_counter.most_common(10):
        lines.append(f"| {ctrl} | {count} |")

    report_md = "\n".join(lines) + "\n"
    md_path.write_text(report_md, encoding="utf-8")

    agg_metrics = {
        "risk_score": int(round(avg_score)),
        "risk_grade": "F" if avg_score >= 80 else ("D" if avg_score >= 60 else ("C" if avg_score >= 40 else ("B" if avg_score >= 20 else "A"))),
        "risk_label": f"Sector Mean ({len(df)} Banks)",
        "exposed_ports_count": int(df["exposed_ports_count"].sum()),
        "kev_hits": total_kevs,
        "severity_counts": {"CRITICAL": int(df["critical_findings"].sum())},
    }
    pdf_bytes = markdown_to_pdf_bytes(
        report_md,
        target_domain=f"Indian BFSI Benchmark ({len(df)} Banks)",
        risk_metrics=agg_metrics,
        target_asn="Multi-Bank Sector Aggregate",
        subdomains_count=int(df["subdomains_count"].sum()),
        resolved_ips_count=int(df["resolved_ips_count"].sum()),
        orientation="L",
    )
    pdf_path.write_bytes(pdf_bytes)

    return {
        "banks_count": len(df),
        "avg_risk_score": avg_score,
        "csv_path": str(csv_path),
        "md_path": str(md_path),
        "pdf_path": str(pdf_path),
    }


def run_batch_benchmark(
    input_csv: Path = DEFAULT_TARGETS_CSV,
    output_dir: Path = DEFAULT_BATCH_DIR,
    limit: Optional[int] = None,
    delay_seconds: float = 5.0,
    resume: bool = False,
) -> Dict[str, Any]:
    """
    Sequentially scans targets from `input_csv` in 100% passive mode via `run_finrecon_swarm`,
    persists per-bank JSON/MD/PDF artifacts under `output_dir`, and aggregates sector benchmarks.
    """
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    targets = load_targets_csv(input_csv)
    if limit is not None and limit > 0:
        targets = targets[:limit]

    completed = 0
    skipped = 0
    failed: List[str] = []

    for idx, item in enumerate(targets):
        domain = item["domain"]
        bank_name = item["bank_name"]
        category = item["category"]
        slug = _slugify(domain)
        snap_path = out_dir / f"{slug}_snapshot.json"

        if resume and snap_path.exists():
            logger.info("[BATCH %d/%d] Skipping %s (snapshot exists)", idx + 1, len(targets), domain)
            skipped += 1
            continue

        logger.info("[BATCH %d/%d] Scanning %s (%s | %s)", idx + 1, len(targets), bank_name, domain, category)
        try:
            final_state = dict(run_finrecon_swarm(domain, save_artifacts=False, save_history=False))
            final_state["bank_name"] = bank_name
            final_state["category"] = category
            final_state["scanned_at_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            snap_path.write_text(json.dumps(final_state, indent=2, default=str), encoding="utf-8")

            report_md = str(final_state.get("final_markdown_report", ""))
            (out_dir / f"{slug}_bfsi_report.md").write_text(report_md, encoding="utf-8")

            pdf_bytes = markdown_to_pdf_bytes(
                report_md,
                target_domain=domain,
                risk_metrics=final_state.get("risk_metrics", {}),
                target_asn=final_state.get("target_asn", "Unknown"),
                subdomains_count=len(final_state.get("discovered_subdomains", []) or []),
                resolved_ips_count=len(final_state.get("resolved_ips", []) or []),
            )
            (out_dir / f"{slug}_bfsi_report.pdf").write_bytes(pdf_bytes)
            completed += 1
        except Exception as exc:
            logger.error("[BATCH] Failed %s (%s): %s", bank_name, domain, exc)
            failed.append(f"{domain}: {exc}")

        if idx < len(targets) - 1 and delay_seconds > 0:
            time.sleep(delay_seconds)

    agg = aggregate_batch_reports(out_dir)
    agg.update({"completed_now": completed, "skipped_resume": skipped, "failed": failed})
    return agg


def main():
    parser = argparse.ArgumentParser(
        description="FinRecon-Swarm 100% Passive Indian BFSI Batch Benchmarking Runner"
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_TARGETS_CSV, help="Path to target CSV")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_BATCH_DIR, help="Output directory for batch artifacts")
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of targets to process")
    parser.add_argument("--delay", type=float, default=5.0, help="Seconds to wait between targets for API politeness")
    parser.add_argument("--resume", action="store_true", help="Skip targets that already have a snapshot in output-dir")
    parser.add_argument("--aggregate-only", action="store_true", help="Only aggregate existing snapshots in output-dir")
    args = parser.parse_args()

    if args.aggregate_only:
        summary = aggregate_batch_reports(args.output_dir)
    else:
        summary = run_batch_benchmark(
            input_csv=args.input,
            output_dir=args.output_dir,
            limit=args.limit,
            delay_seconds=args.delay,
            resume=args.resume,
        )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
