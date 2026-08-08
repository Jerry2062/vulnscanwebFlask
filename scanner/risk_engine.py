from dataclasses import dataclass
from typing import List, Dict
from .port_scanner import PortResult

@dataclass
class Finding:
    title: str
    severity: str  # Low | Medium | High
    evidence: Dict
    recommendation: str

class RiskEngine:
    """
    Simple rule-based risk classification. Explainable and safe.
    """

    HIGH_RISK_PORTS = {21, 23, 445, 3389}     # FTP, Telnet, SMB, RDP (context dependent)
    MEDIUM_RISK_PORTS = {135, 139, 22, 80, 8080}   # SSH/HTTP/admin-ish services
    LOW_RISK_PORTS = {53, 123, 443}           # DNS/NTP/HTTPS (not always low, but baseline)

    def classify_port(self, p: PortResult) -> str:
        if p.port in self.HIGH_RISK_PORTS:
            return "High"
        if p.port in self.MEDIUM_RISK_PORTS:
            return "Medium"
        if p.port in self.LOW_RISK_PORTS:
            return "Low"
        return "Low"

    def build_port_findings(self, ports: List[PortResult]) -> List[Finding]:
        findings: List[Finding] = []
        for p in ports:
            if p.state != "open":
                continue

            sev = self.classify_port(p)
            title = f"Open port detected: {p.port}/{p.protocol} ({p.service or 'unknown service'})"

            rec = "Confirm this service is required. Restrict access with firewall rules and limit exposure."
            if p.port == 21:
                rec = "Avoid plain FTP. Use SFTP/FTPS. If FTP is required, restrict to internal network."
            elif p.port == 23:
                rec = "Disable Telnet. Replace with SSH."
            elif p.port == 445:
                rec = "Restrict SMB to internal networks only. Disable if not needed."
            elif p.port == 3389:
                rec = "Restrict RDP to VPN/internal network. Enforce MFA and strong access policies."
            elif p.port == 80:
                rec = "If this is a web service, prefer HTTPS. Ensure secure headers and patch the server."
            elif p.port == 22:
                rec = "If SSH is required, restrict by IP, disable password logins if possible, and use keys."

            findings.append(
                Finding(
                    title=title,
                    severity=sev,
                    evidence={
                        "port": p.port,
                        "protocol": p.protocol,
                        "service": p.service,
                        "product": p.product,
                        "version": p.version,
                    },
                    recommendation=rec,
                )
            )
        return findings
