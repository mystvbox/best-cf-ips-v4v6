"""china_probe 的离线单元测试（不访问 Globalping）。"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import china_probe as cp  # noqa: E402


def probe_item(
    *,
    asn=4134,
    status_code=200,
    body="fl=123abc\ncolo=HKG\n",
    tcp=100.0,
    cf_ray="a6112e75-HKG",
    result_status="finished",
    country="CN",
    network="Chinanet",
):
    return {
        "probe": {
            "asn": asn,
            "country": country,
            "region": "Eastern Asia",
            "city": "Test",
            "network": network,
            "latitude": 23.0,
            "longitude": 113.0,
        },
        "result": {
            "status": result_status,
            "statusCode": status_code,
            "rawBody": body,
            "timings": {"tcp": tcp, "total": tcp + 100},
            "headers": {"cf-ray": cf_ray},
        },
    }


def sample(probe_key, rtt, ok=True, colo="HKG", at="2026-11-27T00:00:00+00:00",
           total_ms=None, **extra):
    item = {
        "probe_key": probe_key,
        "ok": ok,
        "rtt_ms": rtt,
        "total_ms": total_ms,
        "colo": colo,
        "at": at,
    }
    item.update(extra)
    return item


class ParseProbeResultTest(unittest.TestCase):
    def test_success_trace(self):
        parsed = cp.parse_probe_result(probe_item())
        self.assertEqual(parsed["isp"], "CT")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["rtt_ms"], 100.0)
        self.assertEqual(parsed["colo"], "HKG")
        self.assertEqual(parsed["status_code"], 200)

    def test_403_uses_cf_ray_colo_but_is_not_ok(self):
        parsed = cp.parse_probe_result(
            probe_item(
                status_code=403,
                body="error code: 1034\n",
                tcp=60.0,
                cf_ray="a6112e75-SIN",
            )
        )
        self.assertFalse(parsed["ok"])
        self.assertIsNone(parsed["rtt_ms"])
        self.assertEqual(parsed["colo"], "SIN")
        self.assertEqual(parsed["status_code"], 403)

    def test_non_china_probe_is_ignored(self):
        self.assertIsNone(cp.parse_probe_result(
            probe_item(asn=13335, country="US", network="Cloudflare")
        ))

    def test_extracts_layered_http_timings(self):
        item = probe_item(tcp=80.0)
        item["result"]["timings"] = {
            "dns": None,
            "tcp": 80.0,
            "tls": 40.0,
            "firstByte": 30.0,
            "download": 10.0,
            "total": 160.0,
        }
        parsed = cp.parse_probe_result(item)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["rtt_ms"], 80.0)
        self.assertEqual(parsed["tls_ms"], 40.0)
        self.assertEqual(parsed["ttfb_ms"], 150.0)
        self.assertEqual(parsed["download_ms"], 10.0)
        self.assertEqual(parsed["total_ms"], 160.0)

    def test_layered_timings_are_none_when_missing_or_failed(self):
        legacy = cp.parse_probe_result(probe_item())
        self.assertIsNone(legacy["tls_ms"])
        self.assertIsNone(legacy["ttfb_ms"])
        self.assertIsNone(legacy["download_ms"])
        item = probe_item(status_code=403, body="error code: 1034\n")
        item["result"]["timings"] = {
            "tcp": 60.0, "tls": 30.0, "firstByte": 20.0,
            "download": 5.0, "total": 115.0,
        }
        failed = cp.parse_probe_result(item)
        self.assertFalse(failed["ok"])
        self.assertIsNone(failed["rtt_ms"])
        self.assertIsNone(failed["tls_ms"])
        self.assertIsNone(failed["ttfb_ms"])
        self.assertIsNone(failed["download_ms"])


class CarrierStatusTest(unittest.TestCase):
    def test_two_successful_probes_qualify(self):
        status = cp.carrier_status([sample("a", 100), sample("b", 200)])
        self.assertTrue(status["qualified"])
        self.assertEqual(status["rtt_ms"], 150.0)
        self.assertEqual(status["success_probe_count"], 2)

    def test_one_probe_is_not_enough(self):
        status = cp.carrier_status([sample("a", 100)])
        self.assertFalse(status["qualified"])

    def test_high_rtt_is_rejected(self):
        status = cp.carrier_status([sample("a", 350), sample("b", 360)])
        self.assertFalse(status["qualified"])

    def test_latest_failure_invalidates_old_success(self):
        samples = [
            sample("a", 100, ok=True, at="2026-11-27T00:00:00+00:00"),
            sample("b", 120, ok=True, at="2026-11-27T00:00:00+00:00"),
            sample("a", None, ok=False, at="2026-11-27T01:00:00+00:00"),
        ]
        status = cp.carrier_status(samples)
        self.assertFalse(status["qualified"])
        self.assertEqual(status["success_probe_count"], 1)

    def test_reports_http_total_and_rtt_spread(self):
        status = cp.carrier_status([
            sample("a", 100, colo="HKG", total_ms=500.0),
            sample("b", 140, colo="SJC", total_ms=560.0),
        ])
        self.assertTrue(status["qualified"])
        self.assertEqual(status["rtt_ms"], 120.0)
        self.assertEqual(status["rtt_spread_ms"], 40.0)
        self.assertEqual(status["total_ms"], 530.0)
        self.assertEqual(status["colo"], "HKG")

    def test_missing_total_ms_is_none(self):
        status = cp.carrier_status([sample("a", 100), sample("b", 120)])
        self.assertIsNone(status["total_ms"])
        self.assertEqual(status["rtt_spread_ms"], 20.0)
        self.assertIsNone(status["tls_ms"])
        self.assertIsNone(status["ttfb_ms"])
        self.assertIsNone(status["download_ms"])

    def test_reports_layered_http_timing_medians(self):
        status = cp.carrier_status([
            sample("a", 100, total_ms=500.0, tls_ms=40.0,
                   ttfb_ms=180.0, download_ms=320.0),
            sample("b", 140, total_ms=560.0, tls_ms=60.0,
                   ttfb_ms=210.0, download_ms=350.0),
        ])
        self.assertTrue(status["qualified"])
        self.assertEqual(status["total_ms"], 530.0)
        self.assertEqual(status["tls_ms"], 50.0)
        self.assertEqual(status["ttfb_ms"], 195.0)
        self.assertEqual(status["download_ms"], 335.0)

    def test_layered_metrics_ignore_failed_latest_probe(self):
        samples = [
            sample("a", 100, total_ms=500.0, tls_ms=40.0,
                   ttfb_ms=180.0, download_ms=320.0),
            sample("b", 120, total_ms=540.0, tls_ms=50.0,
                   ttfb_ms=200.0, download_ms=340.0,
                   at="2026-11-27T00:00:00+00:00"),
            sample("b", None, ok=False, total_ms=None, tls_ms=999.0,
                   ttfb_ms=999.0, download_ms=999.0,
                   at="2026-11-27T01:00:00+00:00"),
        ]
        status = cp.carrier_status(samples)
        self.assertFalse(status["qualified"])
        self.assertEqual(status["tls_ms"], 40.0)
        self.assertEqual(status["ttfb_ms"], 180.0)
        self.assertEqual(status["download_ms"], 320.0)


class ApplyChinaProbesTest(unittest.TestCase):
    def _probe(self, asn, network, tcp, tls, first_byte, download):
        item = probe_item(asn=asn, network=network, tcp=tcp)
        item["probe"]["city"] = network
        item["result"]["timings"] = {
            "dns": None,
            "tcp": tcp,
            "tls": tls,
            "firstByte": first_byte,
            "download": download,
            "total": tcp + tls + first_byte + download,
        }
        return item

    def test_apply_backfills_layered_metrics_and_history(self):
        results = [
            self._probe(4837, "Unicom-A", 100.0, 40.0, 30.0, 10.0),
            self._probe(4837, "Unicom-B", 120.0, 50.0, 40.0, 20.0),
            self._probe(4134, "Telecom-A", 80.0, 30.0, 20.0, 5.0),
            self._probe(4134, "Telecom-B", 90.0, 35.0, 25.0, 8.0),
            self._probe(9808, "Mobile-A", 150.0, 60.0, 50.0, 30.0),
            self._probe(9808, "Mobile-B", 160.0, 65.0, 55.0, 35.0),
        ]
        rows = [{"ip": "104.16.0.1", "source_rank": 1, "seed_order": None}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            with mock.patch.object(cp, "_budget_for", return_value=(1, None)), \
                    mock.patch.object(cp, "_create_measurement", return_value={"id": "m1"}), \
                    mock.patch.object(cp, "_wait_measurement", return_value={"results": results}), \
                    redirect_stdout(io.StringIO()):
                stats = cp.apply_china_probes(rows, path, 4, budget=1)
            history = json.loads(path.read_text(encoding="utf-8"))
            record = history["records"][0]
        row = rows[0]
        self.assertEqual(stats["probed"], 1)
        self.assertEqual(stats["qualified"], {"CT": 1, "CU": 1, "CM": 1})
        self.assertTrue(row["china_cu_qualified"])
        self.assertTrue(row["china_cu_cm_qualified"])
        self.assertEqual(row["china_cu_rtt_ms"], 110.0)
        self.assertEqual(row["china_cu_tls_ms"], 45.0)
        self.assertEqual(row["china_cu_ttfb_ms"], 190.0)
        self.assertEqual(row["china_cu_download_ms"], 15.0)
        self.assertEqual(row["china_cu_total_ms"], 205.0)
        self.assertEqual(row["china_cu_rtt_spread_ms"], 20.0)
        self.assertEqual(len(history["records"]), 6)
        self.assertEqual(history["records"][0]["ip"], "104.16.0.1")
        self.assertIn("tls_ms", record)
        self.assertIn("ttfb_ms", record)
        self.assertIn("download_ms", record)


class TokenTest(unittest.TestCase):
    def test_normalize_token_strips_bearer_prefix(self):
        self.assertEqual(cp._normalize_token(" Bearer abc123 "), "abc123")
        self.assertEqual(cp._normalize_token("bearer   xyz"), "xyz")
        self.assertEqual(cp._normalize_token("abc123"), "abc123")

    def test_token_env_priority_and_normalization(self):
        with mock.patch.dict(
            os.environ,
            {"GLOBALPING_TOKEN": "Bearer token-a", "GLOBALPING_API_TOKEN": "token-b"},
            clear=False,
        ):
            self.assertEqual(cp._token(), "token-a")
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in ("GLOBALPING_TOKEN", "GLOBALPING_API_TOKEN")
        }
        env["GLOBALPING_API_TOKEN"] = "bearer token-b"
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(cp._token(), "token-b")


class SelectionTest(unittest.TestCase):
    def test_seed_top20_then_fresh_sources(self):
        rows = []
        for order in range(30):
            rows.append({"ip": "10.0.0.{}".format(order), "seed_order": order,
                         "source_rank": 0, "latency": None})
        for index in range(5):
            rows.append({"ip": "10.0.1.{}".format(index), "source_rank": 1,
                         "latency": 50.0})
        targets = cp._select_targets(rows, [], 22)
        self.assertEqual(len(targets), 22)
        self.assertEqual([row["seed_order"] for row in targets[:20]], list(range(20)))
        self.assertTrue(all(row.get("seed_order") is None for row in targets[20:]))

    def test_extended_seeds_rotate_with_fresh_sources(self):
        rows = []
        records = []
        for order in range(40):
            ip = "10.0.0.{}".format(order)
            rows.append({"ip": ip, "seed_order": order, "source_rank": 0, "latency": None})
            record = sample("p", 100, at="2026-12-17T00:00:00+00:00" if order < 20
                            else "2026-12-10T00:00:00+00:00")
            record["ip"] = ip
            records.append(record)
        for index in range(50):
            rows.append({"ip": "10.0.1.{}".format(index), "source_rank": 1, "latency": 50.0})
        targets = cp._select_targets(rows, records, 24)
        self.assertEqual(len(targets), 24)
        seed_orders = [row["seed_order"] for row in targets if row.get("seed_order") is not None]
        fresh_rows = [row for row in targets if row.get("seed_order") is None]
        self.assertEqual(seed_orders, list(range(20, 32)))
        self.assertEqual(len(fresh_rows), 12)

    def test_seed_rotation_reaches_seeds_past_old_limit(self):
        rows = []
        records = []
        for order in range(60):
            ip = "10.0.0.{}".format(order)
            rows.append({"ip": ip, "seed_order": order, "source_rank": 0, "latency": None})
            if order < 40:
                record = sample("p", 100, at="2026-12-10T00:00:00+00:00")
                record["ip"] = ip
                records.append(record)
        for index in range(10):
            rows.append({"ip": "10.0.1.{}".format(index), "source_rank": 1, "latency": 50.0})
        targets = cp._select_targets(rows, records, 4)
        seed_orders = [row["seed_order"] for row in targets if row.get("seed_order") is not None]
        self.assertEqual(seed_orders, [40, 41])
        self.assertEqual(len(targets), 4)

    def test_partial_probe_retest_prioritized_before_fresh(self):
        rows = []
        records = []
        for order in range(2):
            ip = "10.0.0.{}".format(order)
            rows.append({"ip": ip, "seed_order": order, "source_rank": 0, "latency": None})
            for isp in ("CU", "CT", "CM"):
                for key, rtt in (("{}-a".format(isp), 100), ("{}-b".format(isp), 120)):
                    records.append({
                        "ip": ip, "isp": isp, "probe_key": key, "ok": True,
                        "rtt_ms": rtt, "colo": "HKG", "at": "2026-12-10T00:00:00+00:00",
                    })
        rows.append({"ip": "10.0.1.0", "source_rank": 2, "latency": 80.0})
        rows.append({"ip": "10.0.1.1", "source_rank": 1, "latency": 70.0})
        for index in range(5):
            rows.append({"ip": "10.0.2.{}".format(index), "source_rank": 1, "latency": 60.0})
        records.append({
            "ip": "10.0.1.0", "isp": "CM", "probe_key": "cm-a", "ok": True,
            "rtt_ms": 210.0, "colo": "LAX", "at": "2026-12-16T00:00:00+00:00",
        })
        records.append({
            "ip": "10.0.1.1", "isp": "CM", "probe_key": "cm-a", "ok": False,
            "rtt_ms": None, "colo": "", "at": "2026-12-16T00:00:00+00:00",
        })
        targets = cp._select_targets(
            rows, records, 4, now=datetime(2026, 12, 17, tzinfo=timezone.utc))
        ips = [row["ip"] for row in targets]
        self.assertEqual(len(targets), 4)
        self.assertEqual(ips[0], "10.0.1.0")
        self.assertNotIn("10.0.1.1", ips)
        self.assertEqual(
            [row["seed_order"] for row in targets if row.get("seed_order") is not None],
            [0, 1],
        )

    def test_stale_qualified_recovery_is_refreshed(self):
        rows = []
        records = []
        for order in range(2):
            ip = "10.0.0.{}".format(order)
            rows.append({"ip": ip, "seed_order": order, "source_rank": 0, "latency": None})
            for key in ("ct-a", "ct-b"):
                records.append({
                    "ip": ip, "isp": "CT", "probe_key": key, "ok": True,
                    "rtt_ms": 100.0, "colo": "HKG", "at": "2026-12-16T00:00:00+00:00",
                })
        rows.append({"ip": "10.0.9.0", "source": "recovery", "source_rank": 6})
        for key in ("ct-a", "ct-b"):
            records.append({
                "ip": "10.0.9.0", "isp": "CT", "probe_key": key, "ok": True,
                "rtt_ms": 100.0, "colo": "HKG", "at": "2026-12-12T00:00:00+00:00",
            })
        for index in range(5):
            rows.append({"ip": "10.0.2.{}".format(index), "source_rank": 1, "latency": 60.0})
        targets = cp._select_targets(
            rows, records, 4, now=datetime(2026, 12, 17, tzinfo=timezone.utc))
        self.assertEqual(len(targets), 4)
        self.assertIn("10.0.9.0", [row["ip"] for row in targets])

    def test_recovery_candidates_filters_qualified_and_version(self):
        history = {"records": [
            {"ip": "104.16.0.1", "isp": "CU", "probe_key": "cu-a", "ok": True,
             "rtt_ms": 100.0, "colo": "HKG", "at": "2026-12-16T00:00:00+00:00"},
            {"ip": "104.16.0.1", "isp": "CU", "probe_key": "cu-b", "ok": True,
             "rtt_ms": 150.0, "colo": "LAX", "at": "2026-12-16T01:00:00+00:00"},
            {"ip": "104.16.0.2", "isp": "CT", "probe_key": "ct-a", "ok": True,
             "rtt_ms": 100.0, "colo": "HKG", "at": "2026-12-16T00:00:00+00:00"},
            {"ip": "2606:4700::1", "isp": "CT", "probe_key": "ct-a", "ok": True,
             "rtt_ms": 100.0, "colo": "SJC", "at": "2026-12-16T00:00:00+00:00"},
            {"ip": "2606:4700::1", "isp": "CT", "probe_key": "ct-b", "ok": True,
             "rtt_ms": 120.0, "colo": "LAX", "at": "2026-12-16T01:00:00+00:00"},
            {"ip": "104.16.0.3", "isp": "CU", "probe_key": "cu-a", "ok": True,
             "rtt_ms": 100.0, "colo": "HKG", "at": "2026-12-01T00:00:00+00:00"},
            {"ip": "104.16.0.3", "isp": "CU", "probe_key": "cu-b", "ok": True,
             "rtt_ms": 110.0, "colo": "HKG", "at": "2026-12-01T00:00:00+00:00"},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            path.write_text(json.dumps(history), encoding="utf-8")
            now = datetime(2026, 12, 17, tzinfo=timezone.utc)
            v4 = cp.recovery_candidates(path, version=4, now=now)
            self.assertEqual([item["ip"] for item in v4], ["104.16.0.1"])
            self.assertEqual(v4[0]["carriers"], ["CU"])
            self.assertEqual(v4[0]["colo"], "HKG")
            self.assertEqual(v4[0]["last_at"], "2026-12-16T01:00:00+00:00")
            v6 = cp.recovery_candidates(path, version=6, now=now)
            self.assertEqual([item["ip"] for item in v6], ["2606:4700::1"])

    def test_recovery_candidates_max_age_filters_stale_evidence(self):
        now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
        records = []
        for at, colo in ((now - timedelta(hours=2), "SJC"), (now - timedelta(hours=1), "SJC")):
            records.append({"ip": "104.16.0.1", "isp": "CT", "probe_key": at.isoformat(),
                            "ok": True, "rtt_ms": 80.0, "colo": colo, "at": at.isoformat()})
        for at in (now - timedelta(hours=2), now - timedelta(hours=1)):
            records.append({"ip": "104.16.0.1", "isp": "CU", "probe_key": at.isoformat(),
                            "ok": True, "rtt_ms": 120.0, "colo": "LAX", "at": at.isoformat()})
        for at in (now - timedelta(hours=100), now - timedelta(hours=101)):
            records.append({"ip": "104.16.0.2", "isp": "CT", "probe_key": at.isoformat(),
                            "ok": True, "rtt_ms": 50.0, "colo": "HKG", "at": at.isoformat()})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            path.write_text(json.dumps({"records": records}), encoding="utf-8")
            recent = cp.recovery_candidates(path, version=4, now=now, max_age_hours=96)
            default = cp.recovery_candidates(path, version=4, now=now)
        self.assertEqual([item["ip"] for item in recent], ["104.16.0.1"])
        self.assertEqual(recent[0]["carriers"], ["CT", "CU"])
        self.assertEqual(recent[0]["qualified_count"], 2)
        self.assertEqual(recent[0]["best_rtt_ms"], 80.0)
        self.assertEqual(recent[0]["colo"], "SJC")
        self.assertEqual([item["ip"] for item in default], ["104.16.0.1", "104.16.0.2"])

    def test_compact_keeps_latest_per_probe(self):
        records = [
            sample("a", 100, at="2026-11-27T00:00:00+00:00"),
            sample("a", 90, at="2026-11-27T01:00:00+00:00"),
            sample("b", 120, at="2026-11-27T00:00:00+00:00"),
        ]
        for index, record in enumerate(records):
            record["ip"] = "1.1.1.1"
            record["isp"] = "CT"
        compacted = cp._compact_records(records)
        self.assertEqual(len(compacted), 2)
        latest = [row for row in compacted if row["probe_key"] == "a"][0]
        self.assertEqual(latest["rtt_ms"], 90)
        # 按时间倒序返回，MAX_RECORDS 截断时优先保留更新的证据。
        self.assertEqual([row["probe_key"] for row in compacted], ["a", "b"])

    def test_compact_truncation_keeps_newest_evidence(self):
        records = []
        for hour in range(5):
            records.append({
                "ip": "104.16.0.1", "isp": "CU", "probe_key": "p{}".format(hour),
                "ok": True, "rtt_ms": 100.0, "at": "2026-12-16T0{}:00:00+00:00".format(hour),
            })
        # 模拟一条很早写入、最近刚复测的记录：更新后应排到最前。
        records[0]["at"] = "2026-12-16T09:00:00+00:00"
        compacted = cp._compact_records(records)[:3]
        self.assertEqual([row["probe_key"] for row in compacted], ["p0", "p4", "p3"])


if __name__ == "__main__":
    unittest.main()
