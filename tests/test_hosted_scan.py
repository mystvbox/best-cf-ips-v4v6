"""hosted_scan 的离线单元测试（不访问网络）。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import hosted_scan as hs  # noqa: E402


class ChinaPoolTest(unittest.TestCase):
    def test_keeps_extended_seed_pool_before_fresh(self):
        rows = []
        for order in range(45):
            rows.append({"ip": "10.0.0.{}".format(order), "source": "seed", "seed_order": order})
        for index in range(200):
            rows.append({"ip": "10.0.1.{}".format(index), "source": "wetest",
                         "source_rank": 1, "latency": 10.0})
        pool = hs.china_pool(rows, 150)
        self.assertEqual(len(pool), 150)
        seeds = [row for row in pool if row["source"] == "seed"]
        self.assertEqual([row["seed_order"] for row in seeds], list(range(40)))
        self.assertEqual(sum(1 for row in pool if row["source"] != "seed"), 110)

    def test_respects_pool_limit(self):
        rows = [{"ip": "10.0.0.{}".format(i), "source": "seed", "seed_order": i} for i in range(60)]
        self.assertEqual(len(hs.china_pool(rows, 30)), 30)


class SeedLiveRankTest(unittest.TestCase):
    def _row(self, **extra):
        row = {"seed_priority": 0, "china_tested_isps": 2, "china_any_qualified": True}
        row.update(extra)
        return row

    def test_untested_preferred_carrier_does_not_demote(self):
        row = self._row(china_cu_qualified=False, china_cu_tested=False,
                        china_ct_qualified=True, china_ct_tested=True)
        self.assertEqual(hs.seed_live_rank(row, "CU"), 0)

    def test_tested_failed_preferred_carrier_is_demoted(self):
        row = self._row(china_cu_qualified=False, china_cu_tested=True,
                        china_ct_qualified=True, china_ct_tested=True)
        self.assertEqual(hs.seed_live_rank(row, "CU"), 1)


if __name__ == "__main__":
    unittest.main()
