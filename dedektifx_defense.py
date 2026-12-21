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
    """Confirm the exact inbound/outbound pair through Windows Firewall."""
    name = rule_name(target)
    script = (
        "$ErrorActionPreference = 'Stop';"
        "$names = @('" + name + "_IN','" + name + "_OUT');"
        "$count = 0;"
        "foreach ($n in $names) {"
        "$r = Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue;"
        "if ($r -and $r.Enabled -eq 'True' -and $r.Action -eq 'Block') {"
        "$a = $r | Get-NetFirewallAddressFilter;"
        "if ($a.RemoteAddress -contains '" + target + "') { $count++ }"
        "}"
        "};"
        "Write-Output $count"
    )
    result = run_ps(script, runner=runner)
    if result.returncode != 0:
        raise RuntimeError("Firewall rule inspection failed")
    output = result.stdout.strip()
    if output not in ("0", "1", "2"):
        raise RuntimeError("Unexpected firewall inspection output")
    return {"target": target, "blocked": output == "2",
            "present_rules": int(output), "verified": True}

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
    result_state = inspect_rule(target, runner=runner)
    verified = result_state["blocked"] if action == "block" else result_state["present_rules"] == 0
    if not verified:
        raise RuntimeError("Firewall action could not be verified")
    return {"action": action, "target": target, "applied": True,
            "verified": verified, "scope": "local-windows-host",
            "checked_at": datetime.now(timezone.utc).isoformat()}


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
