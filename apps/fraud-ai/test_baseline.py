import unittest
from pathlib import Path

from baseline import fit, replay


class BaselineTest(unittest.TestCase):
    def test_synthetic_history(self):
        model = fit(Path("database/seeds/history.csv"))
        self.assertEqual(model["SIM-A01"], 200000)
        rows = replay(model)
        self.assertEqual(len({r["reference"] for r in rows}), len(rows))
        self.assertEqual(rows, sorted(rows, key=lambda r: r["time"]))
