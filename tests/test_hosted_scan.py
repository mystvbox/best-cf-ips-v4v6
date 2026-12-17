"""hosted_scan 的离线单元测试（不访问网络）。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import hosted_scan as hs  # noqa: E402


class CloudflareNetsTest(unittest.TestCase):
    def test_parse_api_payload(self):
        payload = {
            "success": True,
            "result": {
                "ipv4_cidrs": ["104.16.0.0/13", "172.64.0.0/13"],
                "ipv6_cidrs": ["2606:4700::/32"],
            },
        }
        v4 = hs._parse_cf_api_nets(payload, 4)
        v6 = hs._parse_cf_api_nets(payload, 6)
        self.assertEqual([str(net) for net in v4], ["104.16.0.0/13", "172.64.0.0/13"])
        self.assertEqual([str(net) for net in v6], ["2606:4700::/32"])

    def test_parse_api_payload_rejects_invalid(self):
        with self.assertRaises(ValueError):
            hs._parse_cf_api_nets({"success": False, "result": {}}, 4)
        with self.assertRaises(ValueError):
            hs._parse_cf_api_nets({"success": True, "result": {"ipv4_cidrs": []}}, 4)
        with self.assertRaises(ValueError):
            hs._parse_cf_api_nets({"success": True, "result": {"ipv4_cidrs": ["bad"]}}, 4)

    def test_load_cf_nets_prefers_api(self):
        payload = {
            "success": True,
            "result": {
                "ipv4_cidrs": ["104.16.0.0/13"],
                "ipv6_cidrs": ["2606:4700::/32"],
            },
        }
        calls = []

        def fake_http_get(url, timeout=15, retries=2):
            calls.append(url)
            if url == hs.CF_IPS_API_URL:
                return json.dumps(payload).encode("utf-8")
            raise AssertionError("API 成功时不应请求 " + url)

        with mock.patch.object(hs, "http_get", fake_http_get), \
                mock.patch.object(hs, "log"), mock.patch.object(hs, "warn"):
            nets = hs.load_cf_nets()
        self.assertEqual(calls, [hs.CF_IPS_API_URL])
        self.assertEqual([str(net) for net in nets[4]], ["104.16.0.0/13"])
        self.assertEqual([str(net) for net in nets[6]], ["2606:4700::/32"])

    def test_load_cf_nets_api_missing_family_falls_back_to_text(self):
        payload = {"success": True, "result": {"ipv4_cidrs": ["104.16.0.0/13"]}}
        calls = []

        def fake_http_get(url, timeout=15, retries=2):
            calls.append(url)
            if url == hs.CF_IPS_API_URL:
                return json.dumps(payload).encode("utf-8")
            if url == hs.CF_V6_URL:
                return b"2606:4700::/32\n"
            raise AssertionError("unexpected url " + url)

        with mock.patch.object(hs, "http_get", fake_http_get), \
                mock.patch.object(hs, "log"), mock.patch.object(hs, "warn"):
            nets = hs.load_cf_nets()
        self.assertEqual([str(net) for net in nets[4]], ["104.16.0.0/13"])
        self.assertEqual([str(net) for net in nets[6]], ["2606:4700::/32"])
        self.assertEqual(calls, [hs.CF_IPS_API_URL, hs.CF_V6_URL])

    def test_load_cf_nets_uses_builtin_when_all_remote_fail(self):
        calls = []

        def fake_http_get(url, timeout=15, retries=2):
            calls.append(url)
            raise OSError("network down")

        with mock.patch.object(hs, "http_get", fake_http_get), \
                mock.patch.object(hs, "log"), mock.patch.object(hs, "warn"):
            nets = hs.load_cf_nets()
        self.assertEqual(calls, [hs.CF_IPS_API_URL, hs.CF_V4_URL, hs.CF_V6_URL])
        self.assertTrue(nets[4])
        self.assertTrue(nets[6])
        self.assertTrue(all(net.version == 4 for net in nets[4]))
        self.assertTrue(all(net.version == 6 for net in nets[6]))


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
