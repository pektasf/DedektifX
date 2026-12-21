# DEDEKTIF X — Real IDS integration assessment

## Implemented: Suricata EVE JSON (read-only)

This is an optional data source inside the existing DEDEKTIF X API and its **existing overview dashboard**, not a separate lab application. Suricata itself must already be installed/configured on an authorized network sensor. Set `DEDEKTIFX_SURICATA_EVE_PATH` to the EVE JSONL file path before launching the existing `net_monitor.py`. The existing app then exposes read-only `GET /api/ids_external`; the existing overview shows the latest external alert signatures. When not configured, the app continues to run without Suricata.

Example Windows PowerShell session:

```powershell
$env:DEDEKTIFX_SURICATA_EVE_PATH = "C:\\suricata\\log\\eve.json"
python net_monitor.py
```

This adapter reads bounded portions of an existing log file only; no native IDS binaries or dependencies are bundled. The log file may contain sensitive IPs and alert evidence: keep it locally protected and never commit it.

## Upstream repository assessment

| Project | Use | Decision |
|---|---|---|
| https://github.com/OISF/suricata | IDS/IPS and EVE JSON event source | **Read-only log adapter implemented**; no vendor code copied; GPLv2 obligations require review before any redistribution of its own software |
| https://github.com/zeek/zeek | Network metadata and protocol analytics | Future log import; BSD license; not yet integrated |
| https://github.com/wazuh/wazuh | Windows endpoint telemetry and SIEM | Future connector; check deployment burden and license details; not integrated |
| https://github.com/nmap/nmap | Authorized network asset discovery | Existing scanner already invokes Nmap when installed; its custom license requires review before redistribution |
| https://github.com/apache/caldera | Controlled adversary emulation | Research/reference for isolated, authorized exercise infrastructure only; **not embedded or invoked** |

The repository does not gain the upstream projects' detection coverage simply by reading their output. External alerts require a properly operating sensor and rule set.

## Security scope

The existing DEDEKTIF X program has potentially privileged APIs; do not expose its HTTP server to untrusted networks before authentication and endpoint authorization are implemented. Defensive IP blocking should apply to the local host or a router/AP for which the operator has explicit administrative authority. Do not add undiscriminating network-disruption functionality. High-impact controls should require confirmation, audit trail, scope validation and rollback.

## Tests

```powershell
python -m unittest discover -s tests -v
```
