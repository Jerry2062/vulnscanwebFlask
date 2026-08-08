from typing import List
import requests
from .risk_engine import Finding

# Silence SSL warnings for self-signed certs (we are not validating cert chains here)
requests.packages.urllib3.disable_warnings()


COMMON_ADMIN_PATHS = [
    "/admin",
    "/login",
    "/dashboard",
    "/administrator",
    "/manage",
]

SECURITY_HEADERS = [
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
]


class WebMisconfigChecker:
    """
    Performs safe, read-only HTTP checks.
    No authentication, no brute force, no content modification.
    """

    def check(self, host: str, port: int) -> List[Finding]:
        findings: List[Finding] = []

        # Treat 443 (and common TLS ports) as HTTPS; everything else defaults to HTTP
        scheme = "https" if port in (443, 8443) else "http"
        base_url = f"{scheme}://{host}:{port}"

        try:
            response = requests.get(
                base_url,
                timeout=5,
                verify=False,
                allow_redirects=True,
                headers={"User-Agent": "ReadOnlyVulnScan/1.0"},
            )
        except Exception:
            return findings  # skip unreachable services safely

        # 1) HTTP without HTTPS (only meaningful on cleartext ports like 80/8080/8000)
        if scheme == "http":
            findings.append(
                Finding(
                    title="Web service accessible over HTTP",
                    severity="Medium",
                    evidence={"url": base_url},
                    recommendation="Use HTTPS to protect data in transit and redirect HTTP traffic to HTTPS.",
                )
            )

        # 2) Missing common security headers
        missing_headers = [h for h in SECURITY_HEADERS if h not in response.headers]

        # If it's HTTP (not HTTPS), HSTS isn't applicable, so don't complain about it.
        if scheme == "http" and "Strict-Transport-Security" in missing_headers:
            missing_headers.remove("Strict-Transport-Security")

        if missing_headers:
            findings.append(
                Finding(
                    title="Missing common HTTP security headers",
                    severity="Low",
                    evidence={"url": base_url, "missing_headers": missing_headers},
                    recommendation=(
                        "Add standard HTTP security headers to reduce risk from clickjacking, "
                        "MIME sniffing, and some XSS vectors."
                    ),
                )
            )

        # 3) Potential admin paths (HEAD requests only)
        for path in COMMON_ADMIN_PATHS:
            try:
                head = requests.head(
                    base_url + path,
                    timeout=5,
                    verify=False,
                    allow_redirects=True,
                    headers={"User-Agent": "ReadOnlyVulnScan/1.0"},
                )
                if head.status_code < 400:
                    findings.append(
                        Finding(
                            title="Potential administrative endpoint exposed",
                            severity="Medium",
                            evidence={"url": base_url + path, "status": head.status_code},
                            recommendation="Restrict administrative interfaces by IP, authentication controls, or VPN.",
                        )
                    )
            except Exception:
                continue

        return findings
