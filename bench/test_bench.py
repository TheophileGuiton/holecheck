"""Run with: python3 -m unittest discover bench"""
import unittest
from common import apps, sealed
from score import semgrep_findings, tally


@unittest.skipUnless(__import__("common").BENCH.exists(), "run bench/fetch.py first")
class Scoring(unittest.TestCase):
    """Our totals must match the ones RealVuln publishes for Semgrep."""

    def totals(self, language):
        picked = [a for a, l in apps().items() if l == language]
        t = tally({a: semgrep_findings(a) for a in picked})
        return t["TP"], t["FP"], t["FN"]

    def test_python(self):
        self.assertEqual(self.totals("python"), (283, 756, 1616))

    def test_js(self):
        self.assertEqual(self.totals("js"), (276, 2240, 1960))

    def test_split(self):
        self.assertEqual(sum(map(sealed, apps())), 40)


if __name__ == "__main__":
    unittest.main()
