"""Contract checks for the integrated security tools catalog."""
import unittest
from dedektifx_tools import TOOLS, catalog


class SecurityToolCatalogTests(unittest.TestCase):
    def test_unique_allowlisted_upstream_links(self):
        ids = [item["id"] for item in TOOLS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(x["url"].startswith("https://github.com/") for x in TOOLS))

    def test_attack_emulation_never_executable_by_catalog(self):
        for item in TOOLS:
            with self.subTest(item=item["id"]):
                if item["category"] == "adversary-emulation":
                    self.assertEqual(item["execution"], "disabled")
                    self.assertEqual(item["mode"], "reference-only")

    def test_result_is_immutable_from_callers(self):
        data = catalog()
        self.assertFalse(data["execution_available"])
        data["tools"][0]["name"] = "tampered"
        self.assertNotEqual(TOOLS[0]["name"], "tampered")

    def test_integrated_sources_exposed(self):
        tools = {item["id"]: item for item in TOOLS}
        self.assertEqual(tools["suricata"]["execution"], "read-only")
        self.assertEqual(tools["nmap"]["mode"], "existing-local-tool")


if __name__ == "__main__":
    unittest.main()
