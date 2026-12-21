"""Offline deterministic defense lab. No network access, packet injection or OS changes."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json


@dataclass(frozen=True)
class LabEvent:
    tick: int
    source: str
    kind: str
    target: str = ""
    count: int = 1

    def __post_init__(self):
        if self.tick < 0 or not self.source or self.count < 1:
            raise ValueError("invalid event")
        if self.kind not in ("device_join", "connection_attempt", "arp_change", "dns_lookup"):
            raise ValueError("unsupported event type")


class LabEngine:
    """All actions affect simulated in-memory state ONLY."""
    def __init__(self, scenario="university-defense-demo"):
        self.scenario = scenario
        self.evidence = []
        self.alerts = []
        self.actions = []
        self.isolated = set()
        self.last_tick = -1
        self.prev_hash = "0" * 64

    def _record(self, kind, data):
        item = {"index": len(self.evidence), "kind": kind, "data": data,
                "previous_hash": self.prev_hash}
        raw = json.dumps(item, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        item["hash"] = sha256(raw.encode("utf-8")).hexdigest()
        self.prev_hash = item["hash"]
        self.evidence.append(item)

    def ingest(self, event: LabEvent):
        if event.tick < self.last_tick:
            raise ValueError("events must be ordered by tick")
        self.last_tick = event.tick
        self._record("observation", asdict(event))
        rule = None
        if event.kind == "connection_attempt" and event.count >= 10:
            rule = "High-volume connection attempts"
        elif event.kind == "arp_change":
            rule = "ARP identity change"
        if not rule:
            return None
        alert = {"id": f"LAB-{len(self.alerts)+1:04d}", "tick": event.tick,
                 "source": event.source, "rule": rule, "severity": "high",
                 "status": "needs_review"}
        self.alerts.append(alert)
        self._record("alert", alert.copy())
        return alert.copy()

    def respond(self, alert_id, action, *, approved=False):
        if action not in ("isolate", "release"):
            raise ValueError("unsupported action")
        alert = next((a for a in self.alerts if a["id"] == alert_id), None)
        if alert is None:
            raise ValueError("unknown alert")
        if approved:
            if action == "isolate":
                self.isolated.add(alert["source"])
            else:
                self.isolated.discard(alert["source"])
        result = {"alert_id": alert_id, "action": action, "approved": bool(approved),
                  "status": "simulated" if approved else "denied"}
        self.actions.append(result)
        self._record("response", result.copy())
        return result.copy()

    def report(self):
        return {"scenario": self.scenario, "alerts": self.alerts,
                "actions": self.actions, "evidence": self.evidence,
                "final_hash": self.prev_hash, "isolated": sorted(self.isolated)}

    @staticmethod
    def verify_evidence(items):
        previous = "0" * 64
        for index, item in enumerate(items):
            if item.get("index") != index or item.get("previous_hash") != previous:
                return False
            raw = {key: value for key, value in item.items() if key != "hash"}
            canonical = json.dumps(raw, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            digest = sha256(canonical.encode("utf-8")).hexdigest()
            if digest != item.get("hash"):
                return False
            previous = digest
        return True
