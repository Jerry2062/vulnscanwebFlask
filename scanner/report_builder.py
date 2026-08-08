from dataclasses import asdict
from typing import Dict, List
from datetime import datetime
from .port_scanner import ScanResult
from .risk_engine import Finding

class ReportBuilder:
    def build(self, scan: ScanResult, findings: List[Finding]) -> Dict:
        severity_counts = {"High": 0, "Medium": 0, "Low": 0}
        for f in findings:
            severity_counts[f.severity] += 1

        report = {
            "meta": {
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "target": scan.target,
                "host_up": scan.host_up,
                "tool_mode": "READ-ONLY",
            },
            "summary": {
                "open_ports": len([p for p in scan.ports if p.state == "open"]),
                "findings_total": len(findings),
                "severity_counts": severity_counts,
            },
            "ports": [asdict(p) for p in scan.ports],
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "evidence": f.evidence,
                    "recommendation": f.recommendation,
                }
                for f in findings
            ],
        }
        return report
