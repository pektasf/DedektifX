"""Windows Defender Firewall response controller for DEDEKTIF X.

Real host protection: block traffic between this PC and exactly one specified IPv4.
This does NOT disconnect another device from its router or access point.
Requires elevated Windows and an explicit operator confirmation per action.
Never accepts custom commands or PowerShell code.
"""
import argparse
import ctypes
import ipaddress
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

RULE_PREFIX = "DEDEKTIFX_HOST_BLOCK_"
MAX_RULES = 100


def valid_target(target):
    try:
        ip = ipaddress.ip_address(target)
        return (
            isinstance(ip, ipaddress.IPv4Address)
            and ip.is_private
            and not (ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local)
        )
    except ValueError:
        return False


def rule_name(target):
    if not valid_target(target):
        raise ValueError("Only a private IPv4 target is supported")
    return RULE_PREFIX + str(target).replace(".", "_")


def admin_ready():
    return os.name == "nt" and bool(ctypes.windll.shell32.IsUserAnAdmin())


def run_ps(script, *, runner=subprocess.run):
    if os.name != "nt":
        raise OSError("Windows Defender Firewall is required")
    return runner(["powershell.exe", "-NoProfile", "-NonInteractive",
                   "-Command", script],
                  capture_output=True, text=True, encoding="utf-8",
                  errors="replace", timeout=20, shell=False)


def inspect_rule(target, *, runner=subprocess.run):
    """Return operational status from Windows, never from a local cached flag."""
    name = rule_name(target)
    script = (
        "$ErrorActionPreference = 'Stop';"
        "$r = Get-NetFirewallRule -DisplayName '" + name + "' -ErrorAction SilentlyContinue;"
        "if (-not $r) { Write-Output 'ABSENT'; exit 0 };"
        "$a = $r | Get-NetFirewallAddressFilter;"
        "$d = @($r | Select-Object -ExpandProperty Direction);"
        "Write-Output ('FOUND|' + $r.Enabled + '|' + $r.Direction + '|' + "
        "($a.RemoteAddress -join ','))"
    )
    result = run_ps(script, runner=runner)
    if result.returncode != 0:
        raise RuntimeError("Firewall rule inspection failed")
    output = result.stdout.strip()
    if output == "ABSENT":
        return {"target": target, "exists": False, "verified": True}
    return {"target": target, "exists": output.startswith("FOUND|"),
            "verified": False, "raw_status": output[:200]}


def apply_host_block(target, action, *, approved=False, runner=subprocess.run,
                     platform_check=admin_ready):
    if action not in ("block", "release"):
        raise ValueError("Unsupported firewall action")
    name = rule_name(target)
    if not approved:
        raise PermissionError("Operator confirmation required")
    if not platform_check():
        raise PermissionError("Windows administrator rights required")

    # Escaping isn't used as a substitute for validation. target is canonical IPv4.
    if action == "block":
        script = (
            "$ErrorActionPreference='Stop';"
            "$existing = @(Get-NetFirewallRule -DisplayName '" + name +
            "*' -ErrorAction SilentlyContinue);"
            "if ($existing.Count -ge 2) { exit 0 };"
            "if (-not (Get-NetFirewallRule -DisplayName '" + name + "_IN' -ErrorAction SilentlyContinue)) {"
            "New-NetFirewallRule -DisplayName '" + name + "_IN' -Direction Inbound"
            " -Action Block -RemoteAddress '" + target + "' -Profile Any | Out-Null };"
            "if (-not (Get-NetFirewallRule -DisplayName '" + name + "_OUT' -ErrorAction SilentlyContinue)) {"
            "New-NetFirewallRule -DisplayName '" + name + "_OUT' -Direction Outbound"
            " -Action Block -RemoteAddress '" + target + "' -Profile Any | Out-Null };"
        )
    else:
        script = (
            "$ErrorActionPreference='Stop';"
            "Get-NetFirewallRule -DisplayName '" + name +
            "_IN' -ErrorAction SilentlyContinue | Remove-NetFirewallRule;"
            "Get-NetFirewallRule -DisplayName '" + name +
            "_OUT' -ErrorAction SilentlyContinue | Remove-NetFirewallRule;"
        )
    result = run_ps(script, runner=runner)
    if result.returncode != 0:
        raise RuntimeError("Windows firewall rejected operation: " +
                           (result.stderr or "unknown error")[:200])
    return {"action": action, "target": target, "applied": True,
            "scope": "local-windows-host", "checked_at": datetime.now(timezone.utc).isoformat()}


def main(argv=None):
    parser = argparse.ArgumentParser(description="DEDEKTIF X local host firewall response")
    parser.add_argument("--target", required=True, help="single private IPv4")
    parser.add_argument("--action", required=True, choices=("block", "release"))
    parser.add_argument("--approve", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = apply_host_block(args.target, args.action, approved=args.approve)
    except (PermissionError, ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, **result}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
