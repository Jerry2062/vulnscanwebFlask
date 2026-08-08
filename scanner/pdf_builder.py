from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import cm
from reportlab.lib import colors


class PDFBuilder:
    def build_pdf(self, report: dict, output_path: str) -> None:
        c = canvas.Canvas(output_path, pagesize=A4)
        width, height = A4

        x = 2 * cm
        y = height - 2 * cm

        def line(text: str, dy: int = 14, bold: bool = False):
            nonlocal y
            if y < 2 * cm:
                c.showPage()
                y = height - 2 * cm
            c.setFont("Helvetica-Bold" if bold else "Helvetica", 11 if bold else 10)
            c.drawString(x, y, text)
            y -= dy

        meta = report.get("meta", {})
        summary = report.get("summary", {})
        sev = summary.get("severity_counts", {})

        # Title
        line("READ-ONLY VULNERABILITY ASSESSMENT REPORT", dy=18, bold=True)
        c.setStrokeColor(colors.grey)
        c.line(x, y, width - x, y)
        y -= 16

        # Meta
        line(f"Target: {meta.get('target', '-')}", bold=True)
        line(f"Generated at (UTC): {meta.get('generated_at', '-')}")
        line(f"Host up: {meta.get('host_up', '-')}")
        line(f"Tool mode: {meta.get('tool_mode', 'READ-ONLY')}")

        y -= 10
        line("Summary", dy=16, bold=True)
        line(f"Open ports: {summary.get('open_ports', 0)}")
        line(f"Total findings: {summary.get('findings_total', 0)}")
        line(f"High: {sev.get('High', 0)} | Medium: {sev.get('Medium', 0)} | Low: {sev.get('Low', 0)}")

        y -= 10
        line("Findings", dy=16, bold=True)

        findings = report.get("findings", [])
        if not findings:
            line("No findings generated from the current rule set.")
        else:
            for idx, f in enumerate(findings, start=1):
                line(f"{idx}. [{f.get('severity','-')}] {f.get('title','-')}", bold=True)
                ev = f.get("evidence", {})
                line(f"   Evidence: {str(ev)}", dy=12)
                rec = f.get("recommendation", "")
                line(f"   Recommendation: {rec}", dy=12)
                y -= 6

        y -= 6
        line("Detected Ports", dy=16, bold=True)

        ports = report.get("ports", [])
        if not ports:
            line("No port data available.")
        else:
            for p in ports:
                line(
                    f"- {p.get('port')}/{p.get('protocol')}  "
                    f"{p.get('state')}  "
                    f"{p.get('service','')}  "
                    f"{p.get('product','')} {p.get('version','')}",
                    dy=12
                )

        y -= 12
        line("Ethical Notice", dy=16, bold=True)
        line("This report is generated using read-only checks (no exploitation, no authentication attempts).", dy=12)
        line("Scan only systems you own or have explicit permission to assess.", dy=12)

        c.save()
