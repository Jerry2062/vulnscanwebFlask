def __init__(self, scan_args: str, port_range=(1, 1024)):
    self.scan_args = scan_args
    self.port_range = port_range

    try:
        self.nm = nmap.PortScanner()
    except Exception as e:
        raise RuntimeError(
            "Nmap is not installed or not in PATH. "
            "Install Nmap for Windows and ensure nmap.exe is accessible, then restart your terminal.\n"
            f"Original error: {e}"
        )
