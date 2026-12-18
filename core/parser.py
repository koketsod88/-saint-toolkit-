import re

def parse_nmap_output(output):
    findings = []
    if "Failed to resolve" in output or "Temporary failure" in output or "ERROR" in output:
        return findings
    open_ports = re.findall(r"(\d+)/tcp\s+open\s+(\S+)", output)
    for port, service in open_ports:
        severity = "High" if port in ["21", "22", "23", "3389", "8080"] else "Medium"
        findings.append({
            "severity": severity,
            "category": f"Open Port / Service Detected ({service})",
            "endpoint": f"TCP Port {port}",
            "status": "Active"
        })
    return findings

def parse_nikto_output(output):
    findings = []
    if "ERROR:" in output or "No host" in output:
        return findings
    lines = output.splitlines()
    for line in lines:
        if "+ " in line and not line.startswith("+ Target"):
            findings.append({
                "severity": "Medium",
                "category": "Web Server Misconfiguration / File Disclosure",
                "endpoint": line.strip("+ "),
                "status": "Confirmed"
            })
    return findings
