"""scan.py 的本机扫描离线单元测试（不访问网络）。"""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import scan  # noqa: E402


class InterleaveMixedTest(unittest.TestCase):
    def test_every_four_v4_then_one_v6(self):
        v4 = [{"ip": "v4-{}".format(index)} for index in range(10)]
        v6 = [{"ip": "v6-{}".format(index)} for index in range(5)]
        merged = scan.interleave_mixed(v4, v6)
        top20 = merged[:20]
        self.assertEqual(
            [row["ip"] for row in top20[:6]],
            ["v4-0", "v4-1", "v4-2", "v4-3", "v6-0", "v4-4"],
        )
        self.assertEqual(top20[9]["ip"], "v6-1")
        self.assertEqual(len(merged), 15)

    def test_remaining_v6_is_kept_when_v4_runs_out(self):
        v4 = [{"ip": "v4-0"}]
        v6 = [{"ip": "v6-0"}, {"ip": "v6-1"}]
        merged = scan.interleave_mixed(v4, v6)
        self.assertEqual([row["ip"] for row in merged], ["v4-0", "v6-0", "v6-1"])


class ConfirmEntriesTest(unittest.TestCase):
    def test_median_spread_and_colo_vote(self):
        entries = [{
            "ip": "104.16.0.1", "colo": "HKG", "country": "HK",
            "tls_ms": 300.0, "delay": 50.0, "loss": 0.0,
        }]
        responses = [("HKG", 100.0), ("SJC", 200.0), ("HKG", 120.0)]
        with mock.patch.object(scan, "fetch_colo", side_effect=responses), \
                mock.patch.object(scan, "log"), mock.patch.object(scan, "warn"):
            result = scan.confirm_entries(entries, rounds=3, workers=1, timeout=1.0)
        item = result[0]
        self.assertEqual(item["tls_ms"], 160.0)
        self.assertEqual(item["tls_spread_ms"], 200.0)
        self.assertEqual(item["tls_rounds"], 4)
        self.assertEqual(item["tls_attempts"], 4)
        self.assertEqual(item["colo"], "HKG")

    def test_failed_confirm_keeps_initial_observation(self):
        entries = [{
            "ip": "104.16.0.2", "colo": "SJC", "country": "US",
            "tls_ms": 123.4, "delay": 50.0, "loss": 0.0,
        }]
        responses = [("SJC", None), (None, None)]
        with mock.patch.object(scan, "fetch_colo", side_effect=responses), \
                mock.patch.object(scan, "log"), mock.patch.object(scan, "warn"):
            result = scan.confirm_entries(entries, rounds=2, workers=1, timeout=1.0)
        item = result[0]
        self.assertEqual(item["tls_ms"], 123.4)
        self.assertEqual(item["tls_spread_ms"], 0.0)
        self.assertEqual(item["tls_rounds"], 1)
        self.assertEqual(item["tls_attempts"], 3)
        self.assertEqual(item["colo"], "SJC")

    def test_zero_rounds_marks_single_round(self):
        entries = [{
            "ip": "104.16.0.3", "colo": "LAX", "country": "US",
            "tls_ms": 80.0, "delay": 10.0, "loss": 0.0,
        }]
        with mock.patch.object(scan, "fetch_colo") as fetch:
            result = scan.confirm_entries(entries, rounds=0, workers=2, timeout=1.0)
        fetch.assert_not_called()
        item = result[0]
        self.assertEqual(item["tls_rounds"], 1)
        self.assertEqual(item["tls_attempts"], 1)
        self.assertEqual(item["tls_ms"], 80.0)
        self.assertEqual(item["tls_spread_ms"], 0.0)

    def test_enrich_orders_by_confirmed_median(self):
        rows = [
            {"ip": "104.16.0.1", "delay": 10.0, "loss": 0.0},
            {"ip": "104.16.0.2", "delay": 100.0, "loss": 0.0},
        ]
        calls = {}

        def fake_fetch(ip, timeout):
            count = calls.get(ip, 0)
            calls[ip] = count + 1
            if ip.endswith(".1"):
                return "HKG", 20.0 if count == 0 else 200.0
            return "HKG", 90.0 if count == 0 else 95.0

        with mock.patch.object(scan, "fetch_colo", side_effect=fake_fetch), \
                mock.patch.object(scan, "log"), mock.patch.object(scan, "warn"):
            entries = scan.enrich(rows, 2, 2, 1.0, {"HKG": "HK"}, confirm_rounds=1)
        self.assertEqual([item["ip"] for item in entries], ["104.16.0.2", "104.16.0.1"])
        self.assertEqual([item["tls_ms"] for item in entries], [92.5, 110.0])
        self.assertTrue(all(item["country"] == "HK" for item in entries))
        self.assertTrue(all(item["tls_rounds"] == 2 for item in entries))


class LocalOutputTest(unittest.TestCase):
    def test_write_outputs_uses_four_to_one_mix(self):
        v4 = [
            {"ip": "104.16.0.{}".format(index), "country": "US"}
            for index in range(1, 30)
        ]
        v6 = [
            {"ip": "2606:4700::{:x}".format(index), "country": "US"}
            for index in range(1, 30)
        ]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(scan, "log"):
            scan.write_outputs(Path(tmp), [20], v4, v6, [443], "2026-12-25 20:00")
            lines = (Path(tmp) / "best-cf-ip-scanned-top20.txt").read_text(
                encoding="utf-8").splitlines()
        body = lines[1:]
        self.assertEqual(len(body), 20)
        self.assertEqual(sum(1 for line in body if line.startswith("[")), 4)
        self.assertTrue(body[0].startswith("104.16.0.1:443#"))
        self.assertTrue(body[4].startswith("[2606:4700::1]:443#"))

    def test_diagnostics_include_confirmation_columns(self):
        entries = [{
            "ip": "104.16.0.1", "delay": 12.3, "loss": 0.0,
            "colo": "HKG", "country": "HK", "tls_ms": 55.5,
            "tls_rounds": 2, "tls_attempts": 2, "tls_spread_ms": 4.0,
        }]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(scan, "log"):
            scan.write_diagnostics(Path(tmp), entries, [])
            text = (Path(tmp) / "scan-result.csv").read_text(encoding="utf-8-sig")
        header, data = text.splitlines()[:2]
        self.assertIn("tls_rounds", header)
        self.assertIn("tls_spread_ms", header)
        self.assertIn("55.5", data)
        self.assertIn("HK", data)


class ParseArgsTest(unittest.TestCase):
    def test_confirm_rounds_default_and_negative_rejected(self):
        args = scan.parse_args([])
        self.assertEqual(args.confirm_rounds, 1)
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            scan.parse_args(["--confirm-rounds", "-1"])


if __name__ == "__main__":
    unittest.main()
