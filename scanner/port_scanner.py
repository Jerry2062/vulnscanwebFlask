from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Tuple
import os
import nmap

# Ensure common Windows Nmap paths are in PATH for python-nmap
NMAP_PATHS = [
    r"C:\Program Files (x86)\Nmap",
    r"C:\Program Files\Nmap",
    os.path.expanduser(r"~\AppData\Local\Programs\Nmap"),
]
for path in NMAP_PATHS:
    if os.path.exists(path) and path not in os.environ.get("PATH", ""):
        os.environ["PATH"] += os.pathsep + path

@dataclass
class PortResult:
    port: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""

@dataclass
class ScanResult:
    target: str
    host_up: bool
    ports: List[PortResult]
    raw: Dict[str, Any]

class PortScanner:
    """
    Read-only scanner: detects open ports + basic service info.
    Does NOT exploit vulnerabilities or attempt authentication.
    """

    def __init__(self, scan_args: str, port_range: Tuple[int, int] = (1, 1024)):
        self.scan_args = scan_args
        self.port_range = port_range
        self._nm = None

    @property
    def nm(self) -> nmap.PortScanner:
        if self._nm is None:
            # Re-check PATH before instantiation
            for path in NMAP_PATHS:
                if os.path.exists(path) and path not in os.environ.get("PATH", ""):
                    os.environ["PATH"] += os.pathsep + path
            try:
                self._nm = nmap.PortScanner()
            except nmap.PortScannerError as e:
                raise RuntimeError(
                    "Nmap binary not found on your system. Please install Nmap (https://nmap.org/download.html) and ensure nmap.exe is in your PATH."
                ) from e
        return self._nm

    def scan(self, target: str) -> ScanResult:
        ports_spec = f"{self.port_range[0]}-{self.port_range[1]}"
        result = self.nm.scan(hosts=target, ports=ports_spec, arguments=self.scan_args)

        scan_data = result.get("scan", {})
        host_data = scan_data.get(target)

        # If nmap resolves host differently, handle first host entry
        if not host_data and scan_data:
            first_host = next(iter(scan_data.keys()))
            host_data = scan_data[first_host]
            target = first_host

        if not host_data:
            return ScanResult(target=target, host_up=False, ports=[], raw=result)

        host_up = host_data.get("status", {}).get("state") == "up"

        ports: List[PortResult] = []
        for proto in ("tcp", "udp"):
            if proto in host_data:
                for port, pdata in host_data[proto].items():
                    ports.append(
                        PortResult(
                            port=int(port),
                            protocol=proto,
                            state=pdata.get("state", ""),
                            service=pdata.get("name", "") or "",
                            product=pdata.get("product", "") or "",
                            version=pdata.get("version", "") or "",
                        )
                    )

        ports.sort(key=lambda p: (p.protocol, p.port))
        return ScanResult(target=target, host_up=host_up, ports=ports, raw=result)
