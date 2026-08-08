APP_NAME = "Read-Only Vulnerability Assessment Tool"
DISCLAIMER = """
AUTHORIZED USE ONLY:
This tool performs READ-ONLY security checks (port discovery and non-intrusive analysis).
Do NOT scan systems you do not own or explicitly have permission to assess.
No exploitation, no password attacks, no denial-of-service, no modification of target systems.
"""
DEFAULT_SCAN_ARGS = "-sS -T3 --open -Pn"  # SYN scan, moderate timing, only show open ports
ALLOWED_PORT_RANGE = (1, 1024)  # keep it conservative for small-org baseline scans
