# DEDEKTIF X — Cyber Defense Lab Sprint 0

This is the **first isolated university laboratory prototype**, not an active network attack or blocking tool.

## Run

Requires Python 3.9+; no third-party dependencies.

```powershell
python demo_lab.py
python -m unittest discover -s tests -v
```

The demo generates fictional devices `lab-client-a`, `lab-client-b`, `lab-gateway`, detects two suspicious behaviors, denies an unapproved isolation, then approves simulated isolation and restores connectivity. **Isolation only changes in-memory simulation state**: no socket, packet capture, router, operating system firewall, ARP or Wi-Fi deauthentication operation is invoked.

Each evidence item includes a previous-record SHA-256 hash, verified by `LabEngine.verify_evidence`. Hash chaining detects report modification but by itself does not establish independent authenticity or legal chain-of-custody.

## Next phases

1. Map existing NetGuard APIs and write regression tests before refactoring.
2. Separate read-only discovery and detection from privileged control endpoints.
3. Add lab-only user interface and evidence case export.
4. For explicitly administered lab routers only, evaluate native access-control integrations with target allowlists, human approval, rollback and audit log.
5. Add evidence-linked AI summaries; never give AI direct authorization for network intervention.

## Repository audit note

The public `main` branch contains `devices.json`, `events.log` and compiled `.pyc` files. Inspect for sensitive information, then plan both index and Git history hygiene. This branch does not remove those files.
