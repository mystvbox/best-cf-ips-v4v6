"""hosted_scan 的离线单元测试（不访问网络）。"""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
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
    def test_keeps_all_local_seeds_before_fresh(self):
        rows = []
        for order in range(45):
            rows.append({"ip": "10.0.0.{}".format(order), "source": "seed", "seed_order": order})
        for index in range(200):
            rows.append({"ip": "10.0.1.{}".format(index), "source": "wetest",
                         "source_rank": 1, "latency": 10.0})
        pool = hs.china_pool(rows, 150)
        self.assertEqual(len(pool), 150)
        seeds = [row for row in pool if row["source"] == "seed"]
        self.assertEqual([row["seed_order"] for row in seeds], list(range(45)))
        self.assertEqual(sum(1 for row in pool if row["source"] != "seed"), 105)

    def test_respects_pool_limit(self):
        rows = [{"ip": "10.0.0.{}".format(i), "source": "seed", "seed_order": i} for i in range(60)]
        self.assertEqual(len(hs.china_pool(rows, 30)), 30)


class RecoveryRowsTest(unittest.TestCase):
    def test_load_recovery_rows_only_qualified_and_missing(self):
        history = {"records": [
            {"ip": "104.16.0.1", "isp": "CU", "probe_key": "cu-a", "ok": True,
             "rtt_ms": 100.0, "colo": "HKG", "at": "2026-12-16T00:00:00+00:00"},
            {"ip": "104.16.0.1", "isp": "CU", "probe_key": "cu-b", "ok": True,
             "rtt_ms": 120.0, "colo": "HKG", "at": "2026-12-16T01:00:00+00:00"},
            {"ip": "104.16.0.2", "isp": "CU", "probe_key": "cu-a", "ok": True,
             "rtt_ms": 100.0, "colo": "HKG", "at": "2026-12-16T00:00:00+00:00"},
            {"ip": "104.16.0.2", "isp": "CU", "probe_key": "cu-b", "ok": True,
             "rtt_ms": 120.0, "colo": "HKG", "at": "2026-12-16T01:00:00+00:00"},
            {"ip": "104.16.0.3", "isp": "CT", "probe_key": "ct-a", "ok": True,
             "rtt_ms": 100.0, "colo": "SJC", "at": "2026-12-01T00:00:00+00:00"},
            {"ip": "104.16.0.3", "isp": "CT", "probe_key": "ct-b", "ok": True,
             "rtt_ms": 120.0, "colo": "SJC", "at": "2026-12-01T01:00:00+00:00"},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history-v4.json"
            path.write_text(json.dumps(history), encoding="utf-8")
            rows = hs.load_recovery_rows(
                path, 4, {"104.16.0.2"},
                now=datetime(2026, 12, 17, tzinfo=timezone.utc))
        self.assertEqual([row["ip"] for row in rows], ["104.16.0.1"])
        row = rows[0]
        self.assertEqual(row["source"], "recovery")
        self.assertEqual(row["version"], 4)
        self.assertEqual(row["carriers"], ["CU"])
        self.assertEqual(row["port"], 443)

    def _add_ip(self, records, ip, carriers, when, rtt=100.0):
        for carrier in carriers:
            for suffix in ("a", "b"):
                records.append({
                    "ip": ip, "isp": carrier, "probe_key": carrier + suffix,
                    "ok": True, "rtt_ms": rtt, "colo": "HKG",
                    "at": when.isoformat(),
                })

    def test_load_recovery_rows_limits_and_prefers_strong_recent(self):
        now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
        records = []
        self._add_ip(records, "104.16.0.1", ("CU", "CT", "CM"), now - timedelta(hours=48))
        self._add_ip(records, "104.16.0.2", ("CU", "CT", "CM"), now - timedelta(hours=2))
        self._add_ip(records, "104.16.0.3", ("CU", "CT"), now - timedelta(minutes=30))
        self._add_ip(records, "104.16.0.4", ("CU",), now - timedelta(minutes=10))
        self._add_ip(records, "104.16.0.5", ("CU", "CT", "CM"), now - timedelta(hours=3))
        self._add_ip(records, "104.16.0.6", ("CU", "CT", "CM"), now - timedelta(hours=100))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history-v4.json"
            path.write_text(json.dumps({"records": records}), encoding="utf-8")
            rows = hs.load_recovery_rows(path, 4, set(), now=now, limit=3)
            rows_with_old = hs.load_recovery_rows(path, 4, set(), now=now, limit=4)
            rows_zero = hs.load_recovery_rows(path, 4, set(), now=now, limit=0)
        self.assertEqual(
            [row["ip"] for row in rows],
            ["104.16.0.2", "104.16.0.5", "104.16.0.1"],
        )
        # 超过 96 小时但仍在 7 天有效期内的候选可以被恢复，交给复测刷新。
        self.assertEqual(
            [row["ip"] for row in rows_with_old],
            ["104.16.0.2", "104.16.0.5", "104.16.0.1", "104.16.0.6"],
        )
        self.assertEqual(rows_zero, [])

    def test_load_recovery_rows_default_caps_per_family(self):
        now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
        records = []
        for index in range(12):
            self._add_ip(records, "104.16.1.{}".format(index + 1), ("CU",), now - timedelta(minutes=index))
        for index in range(7):
            self._add_ip(records, "2606:4700::{:x}".format(index + 1), ("CU",), now - timedelta(minutes=index))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            path.write_text(json.dumps({"records": records}), encoding="utf-8")
            v4_rows = hs.load_recovery_rows(path, 4, set(), now=now)
            v6_rows = hs.load_recovery_rows(path, 6, set(), now=now)
        self.assertEqual(len(v4_rows), hs.DEFAULT_RECOVERY_LIMIT_V4)
        self.assertEqual(len(v6_rows), hs.DEFAULT_RECOVERY_LIMIT_V6)
        self.assertEqual(len(v4_rows), 10)
        self.assertEqual(len(v6_rows), 5)


class RankingCompetitionTest(unittest.TestCase):
    def _qualified(self, row, carriers=("CU", "CT", "CM")):
        row["china_tested_isps"] = len(carriers)
        row["china_any_qualified"] = bool(carriers)
        for carrier in ("CU", "CT", "CM"):
            qualified = carrier in carriers
            row["china_{}_qualified".format(carrier.lower())] = qualified
            row["china_{}_tested".format(carrier.lower())] = qualified
            row["china_{}_probes".format(carrier.lower())] = 2 if qualified else 0
        return row

    def _seed(self, order, ip):
        return hs.make_row(ip, 4, "seed", 0, seed_order=order)

    def test_valid_local_seed_stays_ahead_of_qualified_fresh(self):
        seed = self._qualified(self._seed(0, "104.16.0.1"))
        fresh = self._qualified(hs.make_row("104.16.0.2", 4, "wetest", 1, latency=5.0))
        fresh["seed_order"] = None
        ranked = hs.rank_rows([fresh, seed], "CU", 20)
        self.assertEqual([row["ip"] for row in ranked], ["104.16.0.1", "104.16.0.2"])

    def test_failed_top_seed_is_replaced_by_qualified_candidate(self):
        rows = []
        for order in range(20):
            ip = "104.16.0.{}".format(order + 1)
            row = self._seed(order, ip)
            if order == 3:
                row["china_tested_isps"] = 3
                row["china_any_qualified"] = True
                for carrier, qualified in (("cu", False), ("ct", True), ("cm", True)):
                    row["china_{}_qualified".format(carrier)] = qualified
                    row["china_{}_tested".format(carrier)] = True
                    row["china_{}_probes".format(carrier)] = 2
            else:
                self._qualified(row)
            rows.append(row)
        challenger = self._qualified(hs.make_row("104.16.0.200", 4, "wetest", 1, latency=5.0))
        rows.append(challenger)
        ranked = hs.rank_rows(rows, "CU", 20)
        top20 = ranked[:20]
        self.assertIn("104.16.0.200", [row["ip"] for row in top20])
        self.assertNotIn("104.16.0.4", [row["ip"] for row in top20])
        self.assertEqual(top20[-1]["ip"], "104.16.0.200")

    def test_partial_preferred_probe_keeps_local_priority(self):
        seed = self._seed(0, "104.16.0.1")
        seed.update({
            "china_tested_isps": 1,
            "china_any_qualified": False,
            "china_cu_tested": True,
            "china_cu_qualified": False,
            "china_cu_probes": 1,
            "china_ct_probes": 0,
            "china_cm_probes": 0,
        })
        fresh = self._qualified(hs.make_row("104.16.0.2", 4, "wetest", 1, latency=5.0))
        ranked = hs.rank_rows([fresh, seed], "CU", 20)
        self.assertEqual(ranked[0]["ip"], "104.16.0.1")

    def test_all_mode_keeps_grace_until_probes_complete(self):
        seed = self._seed(0, "104.16.0.1")
        seed.update({
            "china_tested_isps": 1,
            "china_any_qualified": False,
            "china_cu_tested": True,
            "china_cu_qualified": False,
            "china_cu_probes": 1,
            "china_ct_probes": 0,
            "china_cm_probes": 0,
        })
        fresh = self._qualified(hs.make_row("104.16.0.2", 4, "wetest", 1, latency=5.0))
        ranked = hs.rank_rows([fresh, seed], "", 20)
        self.assertEqual(ranked[0]["ip"], "104.16.0.1")

    def test_all_carriers_failed_seed_yields_to_qualified(self):
        seed = self._seed(0, "104.16.0.1")
        seed.update({
            "china_tested_isps": 3,
            "china_any_qualified": False,
            "china_cu_tested": True,
            "china_cu_qualified": False,
            "china_cu_probes": 2,
            "china_ct_tested": True,
            "china_ct_qualified": False,
            "china_ct_probes": 2,
            "china_cm_tested": True,
            "china_cm_qualified": False,
            "china_cm_probes": 2,
        })
        fresh = self._qualified(hs.make_row("104.16.0.2", 4, "wetest", 1, latency=5.0))
        ranked = hs.rank_rows([seed, fresh], "", 20)
        self.assertEqual(ranked[0]["ip"], "104.16.0.2")

    def test_new_untested_seed_keeps_grace_priority(self):
        seed = self._seed(0, "104.16.0.1")
        fresh = self._qualified(hs.make_row("104.16.0.2", 4, "wetest", 1, latency=5.0))
        ranked = hs.rank_rows([fresh, seed], "CU", 20)
        self.assertEqual(ranked[0]["ip"], "104.16.0.1")

    def test_local_seed_order_independent_of_input_and_history(self):
        seed0 = self._qualified(self._seed(0, "104.16.0.1"))
        seed1 = self._qualified(self._seed(1, "104.16.0.2"))
        late = self._seed(25, "104.16.0.25")
        fresh = self._qualified(hs.make_row("104.16.0.200", 4, "wetest", 1, latency=5.0))
        fresh["seed_order"] = None
        ranked = hs.rank_rows([fresh, seed1, late, seed0], "CU", 20)
        self.assertEqual(
            [row["ip"] for row in ranked],
            ["104.16.0.1", "104.16.0.2", "104.16.0.200", "104.16.0.25"],
        )
        self.assertEqual(seed0["seed_priority"], 0)
        self.assertEqual(seed1["seed_priority"], 0)
        self.assertEqual(late["seed_priority"], 1)


class VerifiedOutputTest(unittest.TestCase):
    COLO_MAP = {"SJC": "US", "LAX": "US", "HKG": "HK", "SIN": "SG", "FRA": "DE"}

    def _row(self, ip, version=4, carrier="CU", colo="LAX", rtt=150.0, total=None,
             spread=0.0, qualified=True, speed=None, source="seed", seed_order=None,
             extra=None):
        row = hs.make_row(ip, version, source, 0, colo=colo, seed_order=seed_order)
        row["speed_mbps"] = speed
        carriers = dict(extra or {})
        carriers[carrier] = (colo, rtt, total, spread, qualified)
        row["china_colos"] = {}
        for name, (c_colo, c_rtt, c_total, c_spread, c_qualified) in carriers.items():
            lower = name.lower()
            row["china_colos"][name] = c_colo
            row["china_{}_qualified".format(lower)] = c_qualified
            row["china_{}_tested".format(lower)] = True
            row["china_{}_probes".format(lower)] = 2
            row["china_{}_rtt_ms".format(lower)] = c_rtt
            row["china_{}_total_ms".format(lower)] = c_total
            row["china_{}_rtt_spread_ms".format(lower)] = c_spread
        row["china_tested_isps"] = len(carriers)
        row["china_any_qualified"] = any(item[4] for item in carriers.values())
        return row

    def test_cu_prefers_hkg_sjc_over_faster_lax(self):
        lax = self._row("104.16.0.1", colo="LAX", rtt=150.0)
        sjc = self._row("104.16.0.2", colo="SJC", rtt=185.0)
        hkg = self._row("104.16.0.3", colo="HKG", rtt=190.0)
        ordered = hs._verified_subset([lax, sjc, hkg], "CU")
        self.assertEqual(
            [row["ip"] for row in ordered],
            ["104.16.0.2", "104.16.0.3", "104.16.0.1"],
        )

    def test_ct_keeps_asia_edge_ahead_of_us_west(self):
        lax = self._row("104.16.0.1", carrier="CT", colo="LAX", rtt=120.0)
        sin = self._row("104.16.0.2", carrier="CT", colo="SIN", rtt=60.0)
        sjc = self._row("104.16.0.3", carrier="CT", colo="SJC", rtt=170.0)
        ordered = hs._verified_subset([lax, sjc, sin], "CT")
        self.assertEqual(
            [row["ip"] for row in ordered],
            ["104.16.0.2", "104.16.0.3", "104.16.0.1"],
        )

    def test_quality_tiebreak_uses_total_then_spread(self):
        slow_total = self._row("104.16.0.1", colo="HKG", rtt=180.0, total=900.0)
        fast_total = self._row("104.16.0.2", colo="HKG", rtt=180.0, total=600.0)
        ordered = hs._verified_subset([slow_total, fast_total], "CU")
        self.assertEqual([row["ip"] for row in ordered], ["104.16.0.2", "104.16.0.1"])

    def test_quality_tiebreak_uses_ttfb_after_total(self):
        slow_ttfb = self._row("104.16.0.1", colo="HKG", rtt=180.0, total=600.0)
        slow_ttfb["china_cu_ttfb_ms"] = 520.0
        fast_ttfb = self._row("104.16.0.2", colo="HKG", rtt=180.0, total=600.0)
        fast_ttfb["china_cu_ttfb_ms"] = 320.0
        ordered = hs._verified_subset([slow_ttfb, fast_ttfb], "CU")
        self.assertEqual([row["ip"] for row in ordered], ["104.16.0.2", "104.16.0.1"])

    def test_cu_other_non_lax_colos_rank_above_lax(self):
        # 本机实测 FRA 落点 2.70 Mbps，快于 LAX 中位数 0.93；同档不同 colo 靠 LAX 仍排后。
        lax = self._row("104.16.0.1", colo="LAX", rtt=150.0)
        fra = self._row("104.16.0.2", colo="FRA", rtt=220.0)
        ordered = hs._verified_subset([lax, fra], "CU")
        self.assertEqual([row["ip"] for row in ordered], ["104.16.0.2", "104.16.0.1"])

    def test_cu_cm_uses_worse_carrier_edge(self):
        good_cu = self._row(
            "104.16.0.1", carrier="CU", colo="SJC", rtt=170.0,
            extra={"CM": ("HKG", 60.0, None, 0.0, True)},
        )
        bad_cu = self._row(
            "104.16.0.2", carrier="CU", colo="LAX", rtt=150.0,
            extra={"CM": ("HKG", 60.0, None, 0.0, True)},
        )
        ordered = hs._verified_subset([bad_cu, good_cu], "CU+CM")
        self.assertEqual([row["ip"] for row in ordered], ["104.16.0.1", "104.16.0.2"])

    def test_verified_outputs_cap_and_put_v4_first(self):
        v4 = [
            self._row("104.16.0.1", colo="SJC", rtt=160.0),
            self._row("104.16.0.2", colo="HKG", rtt=170.0),
            self._row("104.16.0.3", colo="SJC", rtt=180.0),
        ]
        v6 = [
            self._row("2606:4700::1", version=6, colo="LAX", rtt=100.0),
            self._row("2606:4700::2", version=6, colo="LAX", rtt=110.0),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(hs, "log"), mock.patch.object(hs, "warn"):
                hs.write_verified_outputs(
                    Path(tmp), v4, v6, self.COLO_MAP, "2026-12-25 20:00",
                    limit_v4=2, limit_v6=1,
                )
            lines = (Path(tmp) / "china-cu.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "# 3 best cf ips verified on China 联通 at 2026-12-25 20:00")
        self.assertTrue(lines[1].startswith("104.16.0.1:443#"))
        self.assertTrue(lines[2].startswith("104.16.0.2:443#"))
        self.assertTrue(lines[3].startswith("[2606:4700::1]:443#"))

    def test_interleave_mixed_keeps_v4_majority(self):
        v4 = [{"ip": "v4-{}".format(index)} for index in range(30)]
        v6 = [{"ip": "v6-{}".format(index)} for index in range(30)]
        merged = hs.interleave_mixed(v4, v6)
        top20 = merged[:20]
        self.assertEqual(sum(1 for row in top20 if row["ip"].startswith("v4-")), 16)
        self.assertEqual(sum(1 for row in top20 if row["ip"].startswith("v6-")), 4)
        self.assertEqual(merged[0]["ip"], "v4-0")
        self.assertEqual(merged[4]["ip"], "v6-0")
        self.assertEqual(len(merged), 60)

    def test_diagnostics_include_layered_china_timings(self):
        row = self._row("104.16.0.1", colo="SJC", rtt=160.0, total=520.0)
        row["china_cu_tls_ms"] = 45.0
        row["china_cu_ttfb_ms"] = 205.0
        row["china_cu_download_ms"] = 315.0
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(hs, "log"):
                path = hs.write_diagnostics(
                    Path(tmp), [row], {"v4": {"budget": 1}})
            with path.open(encoding="utf-8", newline="") as handle:
                records = list(csv.DictReader(handle))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["china_cu_tls_ms"], "45.0")
        self.assertEqual(records[0]["china_cu_ttfb_ms"], "205.0")
        self.assertEqual(records[0]["china_cu_download_ms"], "315.0")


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
