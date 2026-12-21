"""Explicitly authorized Nmap TCP assessment for DEDEKTIF X.

Standalone capability within existing product. Does not expose a remotely callable
web endpoint until the application's privileged endpoints have authentication.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from xml.etree import ElementTree

DEFAULT_PORTS = "22,53,80,139,443,445,3389,8080,8443"
MAX_TARGETS = 256

def allowed_target(target, scope):
    """Only a literal single IP inside an explicitly enumerated allowed CIDR."""
    try:
        address = ipaddress.ip_address(target)
        networks = [ipaddress.ip_network(item.strip(), strict=False)
                    for item in scope.split(",") if item.strip()]
        if not networks or len(networks) > 32:
            return False
        if any(net.num_addresses > MAX_TARGETS for net in networks):
            return False
        return not (address.is_multicast or address.is_unspecified or address.is_loopback) and any(
            address in net for net in networks)
    except ValueError:
        return False

def parse_nmap_xml(xml):
    """Extract an accurate single-host outcome, rather than guessing success."""
    root = ElementTree.fromstring(xml)
    hosts = []
    for host in root.findall("./host"):
        addresses = [v.get("addr", "") for v in host.findall("address")]
        ports = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            ports.append({"port": int(port.get("portid", 0)),
                          "protocol": port.get("protocol", ""),
                          "service": service.get("name", "") if service is not None else "",
                          "product": service.get("product", "") if service is not None else ""})
        state = host.find("status")
        hosts.append({"addresses": addresses, "status": state.get("state", "unknown") if state is not None else "unknown",
                      "open_ports": ports})
    return hosts

def assess(target, scope, *, approved=False, nmap_bin=None, timeout=45):
    """Start Nmap with fixed, low-impact arguments; no shell or user-supplied flags."""
    if not approved:
        raise PermissionError("Explicit approval is required")
    if not allowed_target(target, scope):
        raise PermissionError("Target is outside configured approved scope")
    exe = nmap_bin or shutil.which("nmap")
    if not exe:
        raise FileNotFoundError("Nmap not installed")
    cmd = [exe, "-sT", "-Pn", "-T2", "--max-retries", "1",
           "--host-timeout", "25s", "-p", DEFAULT_PORTS, "-oX", "-", target]
    completed = subprocess.run(cmd, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=timeout,
                               shell=False, check=False)
    if completed.returncode != 0:
        raise RuntimeError("Nmap scan failed (exit code %s)" % completed.returncode)
    hosts = parse_nmap_xml(completed.stdout)
    return {"target": target, "scope": scope, "scanner": "nmap", "hosts": hosts,
            "checked_at": datetime.now(timezone.utc).isoformat()}

def main(argv=None):
    parser = argparse.ArgumentParser(description="DEDEKTIF X authorized TCP scan")
    parser.add_argument("--target", required=True, help="Single IP, not range or hostname")
    parser.add_argument("--approve", action="store_true", help="Confirm your authorization")
    args = parser.parse_args(argv)
    scope = os.environ.get("DEDEKTIFX_APPROVED_CIDRS", "")
    try:
        result = assess(args.target, scope, approved=args.approve)
    except (PermissionError, FileNotFoundError, RuntimeError, subprocess.TimeoutExpired) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, **result}, ensure_ascii=False, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
