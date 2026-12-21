"""Static regression checks for the existing DEDEKTIF X dashboard.

Uses Python AST to inspect the dashboard without starting network scanners.
"""
import ast
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "net_monitor.py"
APP = ast.parse(MODULE.read_text(encoding="utf-8"))
DASHBOARD = next(
    node.value.value
    for node in APP.body
    if isinstance(node, ast.Assign)
    and any(isinstance(name, ast.Name) and name.id == "DASHBOARD_HTML"
            for name in node.targets)
    and isinstance(node.value, ast.Constant)
)
SOURCE = MODULE.read_text(encoding="utf-8")


class DashboardContractTests(unittest.TestCase):
    def test_existing_panels_remain(self):
        for original in ("tab-devices", "tab-topology", "miniEventFeed"):
            with self.subTest(original=original):
                self.assertIn(original, DASHBOARD)

    def test_world_map_is_vendor_embedded_and_attributed(self):
        self.assertIn('id="dxWorldThreatPanel"', DASHBOARD)
        self.assertIn('https://cybermap.kaspersky.com/en/widget/dynamic/dark', DASHBOARD)
        self.assertIn('Kaspersky Cyberthreat Live Map', DASHBOARD)
        self.assertIn('loading="lazy"', DASHBOARD)
        self.assertIn("dünyadaki tüm saldırıları", DASHBOARD)

    def test_external_ids_route_and_dashboard_feed(self):
        self.assertIn('path == "/api/ids_external"', SOURCE)
        self.assertIn('Harici IDS · Suricata', DASHBOARD)
        self.assertIn("external_ids_status()", SOURCE)


if __name__ == "__main__":
    unittest.main()
