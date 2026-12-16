import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from redhaven.vulns import (  # noqa: E402
    DATASET_PATH, VulnEntry, dataset_stats, match_vulnerabilities,
    merge_datasets, validate_dataset)


def bundled() -> dict:
    return json.loads(DATASET_PATH.read_text(encoding="utf-8"))


class DatasetTests(unittest.TestCase):
    def test_bundled_dataset_valid_and_grown(self):
        data = bundled()
        self.assertEqual(validate_dataset(data), [])
        stats = dataset_stats(data)
        self.assertGreaterEqual(stats["entries"], 9)
        self.assertEqual(stats["by_severity"]["critical"], 3)
        for entry in data["entries"]:
            self.assertTrue(entry["source_note"].strip())

    def test_new_entries_match_below_fixed_only(self):
        cases = [
            ("litespeed-cache", "6.3.0.1", "6.4", "CVE-2024-28000"),
            ("elementor", "3.29.0", "3.29.1", "CVE-2025-3075"),
            ("woocommerce", "7.8.2", "7.9.0", "CVE-2023-7320"),
            ("woocommerce-product-addon", "33.0.15", "33.0.16", "CVE-2025-11391"),
            ("customer-reviews-woocommerce", "5.93.1", "5.94.0", "CVE-2025-14891"),
            ("wordpress-seo", "28.9", "29.0", "CVE-2026-140996"),
        ]
        for slug, vulnerable, fixed, cve in cases:
            hits = match_vulnerabilities("plugin", slug, vulnerable)
            self.assertEqual([h.cve for h in hits], [cve], slug)
            self.assertEqual(match_vulnerabilities("plugin", slug, fixed), [], slug)

    def test_multi_match_worst_first(self):
        entries = [
            VulnEntry("plugin", "demo", "Demo", "2.0", "2.0", "medium",
                      "Medium issue", "Update.", "CVE-1", "test"),
            VulnEntry("plugin", "demo", "Demo", "3.0", "3.0", "critical",
                      "Critical issue", "Update.", "CVE-2", "test"),
        ]
        hits = match_vulnerabilities("plugin", "demo", "1.0", entries)
        self.assertEqual([h.severity for h in hits], ["critical", "medium"])
        hits = match_vulnerabilities("plugin", "demo", "2.5", entries)
        self.assertEqual([h.cve for h in hits], ["CVE-2"])

    def test_validation_catches_missing_source_and_duplicates(self):
        data = bundled()
        broken = copy.deepcopy(data)
        broken["entries"][0]["source_note"] = ""
        broken["entries"].append(copy.deepcopy(broken["entries"][1]))
        problems = validate_dataset(broken)
        self.assertTrue(any("source_note" in p for p in problems))
        self.assertTrue(any("duplicate" in p for p in problems))

    def test_merge_adds_updates_and_refuses_invalid(self):
        base = bundled()
        incoming = {"dataset_version": "2026-12-20", "entries": [
            {**copy.deepcopy(base["entries"][0]),
             "source_note": "Refreshed source note, checked 2026-12-20."},
            {"type": "plugin", "slug": "demo-plugin", "name": "Demo",
             "affected_below": "1.1", "fixed_in": "1.1", "severity": "low",
             "cve": "CVE-2026-0001", "title": "Demo issue",
             "remediation": "Update.", "source_note": "Test fixture."},
        ]}
        merged, added, updated = merge_datasets(base, incoming)
        self.assertEqual((added, updated), (1, 1))
        self.assertEqual(merged["dataset_version"], "2026-12-20")
        self.assertEqual(len(merged["entries"]), len(base["entries"]) + 1)
        self.assertIn("Refreshed", merged["entries"][0]["source_note"])

        invalid = {"entries": [{"type": "plugin", "slug": "x"}]}
        with self.assertRaises(ValueError):
            merge_datasets(base, invalid)


if __name__ == "__main__":
    unittest.main()
