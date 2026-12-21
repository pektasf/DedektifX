"""DEDEKTIF X simulation: python demo_lab.py"""
import json
from dedektifx_lab import LabEngine, LabEvent


def run_demo():
    lab = LabEngine()
    lab.ingest(LabEvent(1, "lab-client-a", "device_join", "lab-gateway"))
    alert = lab.ingest(LabEvent(2, "lab-client-b", "connection_attempt", "lab-client-a", 15))
    lab.ingest(LabEvent(3, "lab-client-b", "arp_change", "lab-gateway"))
    lab.respond(alert["id"], "isolate", approved=False)
    lab.respond(alert["id"], "isolate", approved=True)
    lab.respond(alert["id"], "release", approved=True)
    return lab


if __name__ == "__main__":
    print(json.dumps(run_demo().report(), ensure_ascii=False, indent=2))
