# utils/pdf_exporter.py
from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Tuple
from fpdf import FPDF
from fpdf.fonts import FontFace


def _sanitize_latin1(text: str) -> str:
    """Replaces smart Unicode punctuation and HTML breaks with clean Latin-1 text."""
    replacements = {
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "--",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "-",
        "\u2026": "...",
        "\u00a0": " ",
        "\u202f": " ",
        "\u200b": "",
        "\u2192": "->",
        "\u2190": "<-",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u2705": "[OK]",
        "\u274c": "[X]",
        "\u26a0": "[!]",
    }
    cleaned = text or ""
    for src, dst in replacements.items():
        cleaned = cleaned.replace(src, dst)
    cleaned = re.sub(r"<br\s*/?>", "; ", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cleaned)
    cleaned = re.sub(r"`([^`]+)`", r"\1", cleaned)
    cleaned = re.sub(r"\*\*([^*]+)\*\*", r"\1", cleaned)
    cleaned = re.sub(r"\*([^*]+)\*", r"\1", cleaned)
    return cleaned.encode("latin-1", "replace").decode("latin-1")


def _soft_wrap_long_tokens(text: str, max_token_len: int = 26) -> str:
    """Inserts spaces in very long unbroken strings (CPEs/URLs) to prevent PDF clipping."""
    parts = text.split(" ")
    wrapped: List[str] = []
    for token in parts:
        if len(token) <= max_token_len:
            wrapped.append(token)
        else:
            chunks = [token[i : i + max_token_len] for i in range(0, len(token), max_token_len)]
            wrapped.append(" ".join(chunks))
    return " ".join(wrapped)


def _severity_color(sev_text: str) -> Optional[Tuple[int, int, int]]:
    upper = sev_text.strip().upper()
    if upper == "CRITICAL":
        return (185, 28, 28)
    if upper == "HIGH":
        return (194, 65, 12)
    if upper == "MEDIUM":
        return (161, 98, 7)
    if upper == "LOW":
        return (21, 128, 61)
    return None


def _grade_colors(grade: str) -> Tuple[Tuple[int, int, int], Tuple[int, int, int]]:
    """Returns (fill_rgb, text_rgb) for the executive risk grade badge."""
    g = str(grade or "A").upper()
    if g in ("F", "D"):
        return (185, 28, 28), (255, 255, 255)
    if g == "C":
        return (217, 119, 6), (255, 255, 255)
    return (21, 128, 61), (255, 255, 255)


class BFSIReportPDF(FPDF):
    def __init__(self, target_domain: str, orientation: str = "P"):
        orient = "L" if str(orientation).upper() == "L" else "P"
        super().__init__(orientation=orient, unit="mm", format="A4")
        self.target_domain = _sanitize_latin1(target_domain)
        self.set_margins(left=12, top=20, right=12)
        self.set_auto_page_break(auto=True, margin=16)

    def header(self):
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, self.w, 14, "F")
        self.set_xy(12, 4)
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(248, 250, 252)
        self.cell(
            self.epw,
            6,
            f"FINRECON-SWARM  |  BFSI PASSIVE CYBER RISK REPORT  |  TARGET: {self.target_domain.upper()}",
            align="L",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.set_xy(self.l_margin, 18)

    def footer(self):
        self.set_y(-12)
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            self.epw,
            8,
            f"100% Passive Ethical OSINT Assessment  |  Confidential  |  Page {self.page_no()}",
            align="C",
        )


def _draw_executive_banner(
    pdf: BFSIReportPDF,
    target_domain: str,
    target_asn: str,
    risk_metrics: Dict[str, Any],
    subdomains_count: int,
    resolved_ips_count: int,
):
    """Draws an executive metadata banner, Risk Score/Grade badge, and 5-box KPI strip."""
    start_y = pdf.get_y()
    banner_h = 26
    total_w = pdf.epw
    badge_w = 48
    info_w = total_w - badge_w - 3

    # Left metadata card
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(203, 213, 225)
    pdf.rect(pdf.l_margin, start_y, info_w, banner_h, "DF")

    pdf.set_xy(pdf.l_margin + 3, start_y + 2.5)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(info_w - 6, 5.5, _sanitize_latin1(f"BFSI Security Assessment: {target_domain}"))

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pdf.set_xy(pdf.l_margin + 3, start_y + 9.0)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(51, 65, 85)
    pdf.cell(info_w - 6, 4.5, _sanitize_latin1(f"Assessment Date: {date_str}"))

    pdf.set_xy(pdf.l_margin + 3, start_y + 14.0)
    pdf.cell(info_w - 6, 4.5, _sanitize_latin1(_soft_wrap_long_tokens(f"ASN / Network: {target_asn}", 45)[:72]))

    pdf.set_xy(pdf.l_margin + 3, start_y + 19.0)
    pdf.set_font("Helvetica", "I", 8.0)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(info_w - 6, 4.5, "Scope: 100% Passive OSINT (CT Logs, DNS/DoH, InternetDB, KEV, EPSS, NVD)")

    # Right Risk Score & Grade badge
    score = int(risk_metrics.get("risk_score", 0))
    grade = str(risk_metrics.get("risk_grade", "A"))
    label = _sanitize_latin1(str(risk_metrics.get("risk_label", "Low Exposure")))
    fill_rgb, text_rgb = _grade_colors(grade)

    badge_x = pdf.l_margin + info_w + 3
    pdf.set_fill_color(*fill_rgb)
    pdf.rect(badge_x, start_y, badge_w, banner_h, "F")

    pdf.set_xy(badge_x, start_y + 2.5)
    pdf.set_font("Helvetica", "B", 7.5)
    pdf.set_text_color(*text_rgb)
    pdf.cell(badge_w, 4, "EXTERNAL RISK SCORE", align="C")

    pdf.set_xy(badge_x, start_y + 7.5)
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(badge_w, 8, f"{score}/100  ({grade})", align="C")

    pdf.set_xy(badge_x, start_y + 18.0)
    pdf.set_font("Helvetica", "B", 8)
    pdf.cell(badge_w, 5, label.upper(), align="C")

    # KPI summary strip
    kpi_y = start_y + banner_h + 3
    sev_counts = risk_metrics.get("severity_counts", {}) or {}
    kpis = [
        ("SUBDOMAINS", str(subdomains_count)),
        ("RESOLVED IPS", str(resolved_ips_count)),
        ("EXPOSED PORTS", str(risk_metrics.get("exposed_ports_count", 0))),
        ("CISA KEV HITS", str(risk_metrics.get("kev_hits", 0))),
        ("CRITICAL RISKS", str(sev_counts.get("CRITICAL", 0))),
    ]
    gap = 2.0
    box_w = (total_w - gap * (len(kpis) - 1)) / len(kpis)
    box_h = 13.0

    for idx, (k_label, k_val) in enumerate(kpis):
        bx = pdf.l_margin + idx * (box_w + gap)
        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(203, 213, 225)
        pdf.rect(bx, kpi_y, box_w, box_h, "DF")

        pdf.set_xy(bx, kpi_y + 1.8)
        pdf.set_font("Helvetica", "B", 6.5)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(box_w, 3.5, k_label, align="C")

        pdf.set_xy(bx, kpi_y + 5.8)
        pdf.set_font("Helvetica", "B", 11)
        is_alert = (k_label in ("CISA KEV HITS", "CRITICAL RISKS") and k_val != "0")
        pdf.set_text_color(185, 28, 28) if is_alert else pdf.set_text_color(15, 23, 42)
        pdf.cell(box_w, 5.5, k_val, align="C")

    pdf.set_xy(pdf.l_margin, kpi_y + box_h + 4)


def _compute_col_widths(headers: List[str], num_cols: int, total_width: float) -> Tuple[float, ...]:
    """Computes proportional column widths based on header semantics so wide tables never clip."""
    if num_cols <= 0:
        return ()

    weights: List[float] = []
    for idx in range(num_cols):
        h = headers[idx].lower() if idx < len(headers) else ""
        if any(k in h for k in ("remediation", "action", "alert", "rationale", "detail")):
            weights.append(2.8)
        elif any(k in h for k in ("control", "ports", "service", "title", "hostname", "metric")):
            weights.append(2.0)
        elif any(k in h for k in ("finding", "cve", "subdomain", "asset", "ip", "owner", "timeline")):
            weights.append(1.5)
        elif any(k in h for k in ("severity", "kev", "cvss", "epss", "status")):
            weights.append(1.0)
        else:
            weights.append(1.4)

    total_weight = sum(weights) or float(num_cols)
    return tuple((w / total_weight) * total_width for w in weights)


def _truncate_table_cell(text: str, max_chars: int = 450) -> str:
    """Caps individual table cell length so no single row exceeds one PDF page height."""
    if len(text) <= max_chars:
        return text
    suffix = " ... [truncated]"
    return text[: max_chars - len(suffix)].rstrip() + suffix


def _render_table(pdf: BFSIReportPDF, table_lines: List[str]):
    """Renders a Markdown pipe-delimited table cleanly with proportional widths & severity colors."""
    rows: List[List[str]] = []
    for line in table_lines:
        stripped = line.strip().strip("|")
        cells = [
            _truncate_table_cell(
                _soft_wrap_long_tokens(_sanitize_latin1(c.strip()), max_token_len=24),
                max_chars=450,
            )
            for c in stripped.split("|")
        ]
        if all(re.fullmatch(r"[:\-\s]*", c) for c in cells):
            continue
        rows.append(cells)

    if not rows:
        return

    num_cols = max(len(r) for r in rows)
    normalized = [r + [""] * (num_cols - len(r)) for r in rows]
    col_widths = _compute_col_widths(normalized[0], num_cols, float(pdf.epw))

    font_size = 6.8 if num_cols >= 6 else 7.8
    line_h = 4.2 if num_cols >= 6 else 4.8

    header_style = FontFace(
        family="Helvetica",
        emphasis="B",
        size_pt=font_size,
        color=(248, 250, 252),
        fill_color=(30, 41, 59),
    )

    pdf.ln(1.5)
    pdf.set_x(pdf.l_margin)
    pdf.set_text_color(30, 41, 59)
    pdf.set_font("Helvetica", "", font_size)

    with pdf.table(
        width=float(pdf.epw),
        col_widths=col_widths,
        borders_layout="HORIZONTAL_LINES",
        headings_style=header_style,
        cell_fill_color=(248, 250, 252),
        cell_fill_mode="EVEN_ROWS",
        line_height=line_h,
        padding=1.4,
        text_align="LEFT",
        repeat_headings=1,
    ) as table:
        for r_idx, row_data in enumerate(normalized):
            row = table.row()
            for c_idx, cell_text in enumerate(row_data):
                cell_style = None
                if r_idx > 0:
                    sev_rgb = _severity_color(cell_text)
                    if sev_rgb:
                        cell_style = FontFace(
                            family="Helvetica",
                            emphasis="B",
                            size_pt=font_size,
                            color=sev_rgb,
                        )
                    elif cell_text.strip().upper() == "YES" and (
                        c_idx < len(normalized[0]) and "kev" in normalized[0][c_idx].lower()
                    ):
                        cell_style = FontFace(
                            family="Helvetica",
                            emphasis="B",
                            size_pt=font_size,
                            color=(185, 28, 28),
                        )
                row.cell(cell_text, style=cell_style)

    pdf.set_x(pdf.l_margin)
    pdf.ln(3)


def _strip_leading_banner_metadata(markdown_text: str) -> str:
    """
    Removes redundant top title and metadata lines when the PDF executive banner
    already displays Target, Date, Scope, and Deterministic Risk Score.
    """
    lines = (markdown_text or "").splitlines()
    idx = 0
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        if stripped.startswith("# "):
            idx += 1
            continue
        if re.match(
            r"^\*\*(?:Target Entity|Assessment Date|Benchmark Date|Date|Deterministic Risk Score|Banks Assessed|Scope):\*\*",
            stripped,
            flags=re.IGNORECASE,
        ):
            idx += 1
            continue
        if stripped in ("---", "***", "___"):
            idx += 1
            break
        break
    return "\n".join(lines[idx:])


def markdown_to_pdf_bytes(
    markdown_text: str,
    target_domain: str,
    risk_metrics: Optional[Dict[str, Any]] = None,
    target_asn: str = "Unknown",
    subdomains_count: int = 0,
    resolved_ips_count: int = 0,
    orientation: str = "P",
) -> bytes:
    """Converts a synthesized BFSI Markdown report into a board-ready executive PDF."""
    pdf = BFSIReportPDF(target_domain=target_domain, orientation=orientation)
    pdf.add_page()

    body_text = markdown_text or ""
    if risk_metrics:
        _draw_executive_banner(
            pdf=pdf,
            target_domain=target_domain,
            target_asn=target_asn,
            risk_metrics=risk_metrics,
            subdomains_count=subdomains_count,
            resolved_ips_count=resolved_ips_count,
        )
        body_text = _strip_leading_banner_metadata(body_text)

    lines = body_text.splitlines()
    i = 0
    while i < len(lines):
        raw_line = lines[i].rstrip()
        stripped = raw_line.strip()

        if not stripped:
            pdf.ln(2.2)
            i += 1
            continue

        if stripped.startswith("|") and "|" in stripped[1:]:
            table_block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                table_block.append(lines[i])
                i += 1
            _render_table(pdf, table_block)
            continue

        if stripped in ("---", "***", "___"):
            pdf.set_draw_color(203, 213, 225)
            y = pdf.get_y() + 1.5
            pdf.line(pdf.l_margin, y, pdf.w - pdf.r_margin, y)
            pdf.ln(3.5)
            pdf.set_x(pdf.l_margin)
            i += 1
            continue

        clean = _soft_wrap_long_tokens(_sanitize_latin1(stripped), max_token_len=45)
        pdf.set_x(pdf.l_margin)

        if clean.startswith("# "):
            pdf.set_font("Helvetica", "B", 14.0)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(pdf.epw, 7.0, clean[2:].strip(), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1.5)
        elif clean.startswith("## "):
            pdf.ln(2.0)
            pdf.set_font("Helvetica", "B", 11.2)
            pdf.set_text_color(30, 58, 138)
            pdf.multi_cell(pdf.epw, 6.0, clean[3:].strip(), new_x="LMARGIN", new_y="NEXT")
            pdf.set_draw_color(30, 58, 138)
            pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
            pdf.ln(2.5)
        elif clean.startswith("### "):
            pdf.set_font("Helvetica", "B", 10.0)
            pdf.set_text_color(51, 65, 85)
            pdf.multi_cell(pdf.epw, 5.5, clean[4:].strip(), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1.0)
        elif clean.startswith(("- ", "* ")):
            pdf.set_font("Helvetica", "", 9.0)
            pdf.set_text_color(30, 41, 59)
            pdf.set_x(pdf.l_margin + 4)
            pdf.multi_cell(pdf.epw - 4, 4.8, f"- {clean[2:].strip()}", new_x="LMARGIN", new_y="NEXT")
        else:
            pdf.set_font("Helvetica", "", 9.0)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(pdf.epw, 4.8, clean, new_x="LMARGIN", new_y="NEXT")

        i += 1

    return bytes(pdf.output())
