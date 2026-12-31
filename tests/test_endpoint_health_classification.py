#!/usr/bin/env python3
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).parents[1]
SOURCE = ROOT / "scripts" / "classify-endpoint-reachability.py"
SPEC = importlib.util.spec_from_file_location("reachability", SOURCE)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ReachabilityClassificationTests(unittest.TestCase):
    def test_all_measurement_combinations(self):
        cases = [
            (True, True, "works"),
            (True, False, "works"),
            (True, None, "works"),
            (False, True, "not_open_from_home"),
            (False, False, "broken"),
            (False, None, "no_data"),
            (None, True, "no_data"),
            (None, False, "no_data"),
            (None, None, "no_data"),
        ]
        for home, foreign, expected in cases:
            with self.subTest(home=home, foreign=foreign):
                self.assertEqual(MODULE.classify_reachability(home, foreign), expected)

    def test_rows_are_copied_and_keep_endpoint_ids(self):
        rows = [{"endpoint": "de-direct", "home": False, "foreign": True}]
        result = MODULE.classify_rows(rows)
        self.assertEqual(result, [{
            "endpoint": "de-direct",
            "home": False,
            "foreign": True,
            "verdict": "not_open_from_home",
        }])
        self.assertEqual(rows, [{"endpoint": "de-direct", "home": False, "foreign": True}])


if __name__ == "__main__":
    unittest.main()
