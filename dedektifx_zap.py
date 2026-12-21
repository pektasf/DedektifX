"""Import actual OWASP ZAP JSON findings into DEDEKTIF X without executing attacks.

Accepted: JSON reports from ZAP traditional report (site -> alerts) or Automation
Framework's similar site representation. Reads pre-existing local files only.
"""
import json
from pathlib import Path

MAX_REPORT_BYTES = 8_000_000
MAX_FINDINGS = 1000

def parse_zap_report(data):
    if not isinstance(data, dict):
        raise ValueError("ZAP report must be a JSON object")
    findings = []
    for site in data.get("site", []):
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name", ""))[:256]
        for item in site.get("alerts", []):
            if not isinstance(item, dict):
                continue
            findings.append({
                "source": "zap",
                "site": site_name,
                "plugin_id": str(item.get("pluginid", item.get("pluginId", "")))[:32],
                "name": str(item.get("alert", item.get("name", "")))[:300],
                "risk": str(item.get("riskcode", item.get("risk", "")))[:32],
                "confidence": str(item.get("confidence", ""))[:32],
                "description": str(item.get("desc", ""))[:1500],
                "remediation": str(item.get("solution", ""))[:1500],
                "instances": len(item.get("instances", [])) if isinstance(item.get("instances", []), list) else 0,
            })
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings

def read_zap_report(path):
    file_path = Path(path)
    if file_path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError("ZAP report exceeds size limit")
    with file_path.open("r", encoding="utf-8") as stream:
        return parse_zap_report(json.load(stream))

def configured_status():
    import os
    path = os.environ.get("DEDEKTIFX_ZAP_REPORT_PATH", "").strip()
    if not path:
        return {"ok": True, "configured": False, "source": "zap", "findings": []}
    try:
        findings = read_zap_report(path)
        return {"ok": True, "configured": True, "source": "zap", "findings": findings}
    except (OSError, ValueError, UnicodeError) as exc:
        return {"ok": False, "configured": True, "source": "zap", "findings": [],
                "error": type(exc).__name__}
