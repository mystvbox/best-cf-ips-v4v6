"""Globalping 中国大陆运营商实测。

对候选 IP 发起 Globalping HTTP 测量，在 CN 电信 / 联通 / 移动的
eyeball-network 探针上访问 ``https://www.cloudflare.com/cdn-cgi/trace``，
记录每个运营商的 TCP RTT 和实际落地 colo。

合格规则：
- 同一运营商至少 2 个不同探针成功；
- 该运营商 TCP RTT 中位数 <= 300ms。

历史证据保留 7 天，每轮优先测新种子和未测过的源候选，并按比例轮换复测
种子保护池（前 SEED_ROTATION_LIMIT 个种子），避免重复消耗额度。没有
Globalping 额度时不会阻塞主流程，直接使用已有历史或源数据。

参考：Globalping API（https://globalping.io/docs/api.globalping.io），
以及 cmliu/edgetunnel 生态里「分运营商验证」的思路。
"""

from __future__ import annotations

import json
import os
import statistics
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

API = "https://api.globalping.io/v1"
USER_AGENT = "best-cf-ips-v4v6-china-probe"

# 中国大陆三大运营商的常见 ASN（含骨干网/城域网）。
ISPS = {
    4134: "CT", 4812: "CT", 4809: "CT", 134774: "CT", 136188: "CT",
    4837: "CU", 17621: "CU", 17622: "CU", 17623: "CU", 9929: "CU", 4808: "CU",
    9808: "CM", 24400: "CM", 24445: "CM", 56040: "CM", 56041: "CM",
    56042: "CM", 56044: "CM", 56046: "CM", 56047: "CM", 56048: "CM",
}
CARRIERS = ("CT", "CU", "CM")

# 每个运营商最多 2 个探针；一次 IP 测量共 6 个探针。
PROBES_PER_ISP = 2
ISP_LOCATIONS = [
    {"country": "CN", "asn": 4134, "tags": ["eyeball-network"], "limit": PROBES_PER_ISP},
    {"country": "CN", "asn": 4837, "tags": ["eyeball-network"], "limit": PROBES_PER_ISP},
    {"country": "CN", "asn": 9808, "tags": ["eyeball-network"], "limit": PROBES_PER_ISP},
]

KEEP_HOURS = 168          # 国内证据有效期：7 天
MIN_PROBES_PER_ISP = 2    # 同一运营商至少 2 个不同探针
MAX_RTT_MS = 300.0        # 运营商 TCP RTT 中位数上限
MAX_RECORDS = 6000        # 历史记录上限，防止仓库无限膨胀
SEED_ROTATION_LIMIT = 40  # 种子保护池：除前 20 主力外，旧种子也入池并轮换复测
DEFAULT_BUDGET_V4 = 24
DEFAULT_BUDGET_V6 = 8
DEFAULT_TIMEOUT = 30.0


# ---------------------------------------------------------------------------
# Globalping API
# ---------------------------------------------------------------------------


def _normalize_token(value: str) -> str:
    token = str(value or "").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    return token


def _token() -> str:
    return _normalize_token(
        os.getenv("GLOBALPING_TOKEN") or os.getenv("GLOBALPING_API_TOKEN") or ""
    )


def _request(url: str, *, method: str = "GET", body=None, timeout: float = 15.0):
    headers = {"User-Agent": USER_AGENT}
    token = _token()
    if token:
        headers["Authorization"] = "Bearer {}".format(token)
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def _create_measurement(ip: str, timeout: float = 20.0):
    body = {
        "type": "http",
        "target": ip,
        "locations": ISP_LOCATIONS,
        "measurementOptions": {
            "protocol": "HTTPS",
            "port": 443,
            "request": {
                "host": "www.cloudflare.com",
                "path": "/cdn-cgi/trace",
                "method": "GET",
            },
        },
    }
    return _request(API + "/measurements", method="POST", body=body, timeout=timeout)


def _wait_measurement(measurement_id: str, timeout: float = DEFAULT_TIMEOUT):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(1.5)
        try:
            result = _request(API + "/measurements/" + measurement_id, timeout=10.0)
        except (OSError, ValueError):
            continue
        if result.get("status") and result.get("status") != "in-progress":
            return result
    return None


def _parse_time(value: str):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def parse_probe_result(item: dict):
    """把 Globalping 的单探针结果转成历史记录；非中国运营商返回 None。"""
    probe = item.get("probe") or {}
    result = item.get("result") or {}
    try:
        asn = int(probe.get("asn") or 0)
    except (TypeError, ValueError):
        asn = 0
    isp = ISPS.get(asn)
    if not isp and str(probe.get("country") or "").upper() == "CN":
        network = str(probe.get("network") or "").lower()
        if "unicom" in network:
            isp = "CU"
        elif "mobile" in network:
            isp = "CM"
        elif "telecom" in network or "chinanet" in network:
            isp = "CT"
    if not isp:
        return None

    status_code = int(result.get("statusCode") or 0)
    body = str(result.get("rawBody") or "")
    trace_ok = any(line.startswith("fl=") for line in body.splitlines()) and any(
        line.startswith("colo=") for line in body.splitlines()
    )
    timings = result.get("timings") or {}
    tcp_ms = timings.get("tcp")
    total_ms = timings.get("total")
    ok = (
        result.get("status") == "finished"
        and 200 <= status_code < 400
        and trace_ok
        and tcp_ms is not None
    )
    colo = ""
    for line in body.splitlines():
        if line.startswith("colo="):
            colo = line.split("=", 1)[1].strip().upper()[:3]
            break
    if not colo:
        # 403/1034 等错误页没有 colo=，但 cf-ray 末尾就是落地代码。
        headers = result.get("headers") or {}
        ray = ""
        for key, value in headers.items():
            if str(key).lower() == "cf-ray":
                ray = str(value)
                break
        if "-" in ray:
            colo = ray.rsplit("-", 1)[-1].strip().upper()[:3]

    probe_key = "|".join(
        str(probe.get(key) or "").strip().lower()
        for key in ("country", "region", "city", "state", "latitude", "longitude", "network")
    ) + "|{}".format(asn)
    return {
        "isp": isp,
        "ok": bool(ok),
        "rtt_ms": round(float(tcp_ms), 2) if ok else None,
        "total_ms": round(float(total_ms), 2) if ok and total_ms is not None else None,
        "colo": colo,
        "status_code": status_code,
        "asn": asn,
        "probe_key": probe_key,
    }


# ---------------------------------------------------------------------------
# 历史记录
# ---------------------------------------------------------------------------


def _load_history(path: Path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(value, dict):
            value.setdefault("records", [])
            return value
    except (OSError, ValueError):
        pass
    return {"records": [], "updated_at": ""}


def _save_history(path: Path, history: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(
        json.dumps(history, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    temp.replace(path)


def _fresh_records(history: dict, now: datetime):
    cutoff = now - timedelta(hours=KEEP_HOURS)
    records = []
    for row in history.get("records", []):
        if not isinstance(row, dict):
            continue
        at = _parse_time(row.get("at", ""))
        if at is None or at < cutoff:
            continue
        records.append(row)
    return records


def _compact_records(records: list):
    """同一 IP + 运营商 + 探针只保留最新一条，避免历史文件无限膨胀。"""
    latest = {}
    for row in records:
        key = (
            str(row.get("ip") or ""),
            str(row.get("isp") or ""),
            str(row.get("probe_key") or ""),
        )
        current = latest.get(key)
        if current is None or str(row.get("at") or "") > str(current.get("at") or ""):
            latest[key] = row
    return list(latest.values())


# ---------------------------------------------------------------------------
# 合格判定
# ---------------------------------------------------------------------------


def carrier_status(samples: list):
    """返回某运营商最近 2 个不同探针的 RTT 中位数、落地 colo 和合格状态。"""
    latest_by_probe = {}
    for sample in sorted(samples, key=lambda x: str(x.get("at") or ""), reverse=True):
        key = str(sample.get("probe_key") or "legacy")
        latest_by_probe.setdefault(key, sample)
    selected = list(latest_by_probe.values())[:PROBES_PER_ISP]

    successful = [
        (float(item["rtt_ms"]), str(item.get("colo") or ""))
        for item in selected
        if item.get("ok") and item.get("rtt_ms") is not None
    ]
    median_rtt = round(statistics.median([rtt for rtt, _ in successful]), 2) if successful else None
    # 用较快探针的落地作为该运营商的代表 colo。
    colo = ""
    if successful:
        fastest = min(successful, key=lambda pair: pair[0])
        colo = fastest[1]
    return {
        "rtt_ms": median_rtt,
        "colo": colo,
        "probe_count": len(selected),
        "success_probe_count": len(successful),
        "qualified": (
            len(successful) >= MIN_PROBES_PER_ISP
            and median_rtt is not None
            and median_rtt <= MAX_RTT_MS
        ),
    }


def _carrier_qualified(row: dict, carrier: str) -> bool:
    return bool((row.get("china_carrier_qualified") or {}).get(carrier))


def _rtt(row: dict, carrier: str):
    value = row.get("china_{}_rtt_ms".format(carrier.lower()))
    return float(value) if value is not None else None


# ---------------------------------------------------------------------------
# 探测与回填
# ---------------------------------------------------------------------------


def _select_targets(rows: list, records: list, budget: int):
    """选择本轮探测目标。

    预算分配：
    1. 从未测过的种子前 20 优先验证（新加入的主力种子立即实测）；
    2. 至少 1/3 预算留给种子保护池（前 SEED_ROTATION_LIMIT 个种子，最久未测优先），
       让被挤出前 20 的旧种子也能轮换复测，不会被源源不断的新鲜源候选饿死；
    3. 其余预算给新鲜源候选（未测过优先），不够再回填种子池与更靠后的种子。
    """
    last_tested = {}
    for record in records:
        ip = str(record.get("ip") or "")
        at = _parse_time(record.get("at", ""))
        if ip and at and (ip not in last_tested or at > last_tested[ip]):
            last_tested[ip] = at
    oldest = datetime.min.replace(tzinfo=timezone.utc)

    def seed_key(row):
        return (
            last_tested.get(row["ip"], oldest),
            row.get("seed_order") if row.get("seed_order") is not None else 99999,
            row["ip"],
        )

    def fresh_key(row):
        return (
            last_tested.get(row["ip"], oldest),
            row.get("source_rank", 9),
            row.get("latency") if row.get("latency") is not None else 9999.0,
            row["ip"],
        )

    urgent = []
    rotation = []
    fresh = []
    tail = []
    for row in rows:
        order = row.get("seed_order")
        if order is None:
            fresh.append(row)
        elif order < 20 and row["ip"] not in last_tested:
            urgent.append(row)
        elif order < SEED_ROTATION_LIMIT:
            rotation.append(row)
        else:
            tail.append(row)
    urgent.sort(key=seed_key)
    rotation.sort(key=seed_key)
    fresh.sort(key=fresh_key)
    tail.sort(key=seed_key)

    selected = []
    seen = set()

    def take(candidates, limit):
        for row in candidates:
            if len(selected) >= limit or row["ip"] in seen:
                continue
            seen.add(row["ip"])
            selected.append(row)
        return selected

    take(urgent, budget)
    if len(selected) >= budget:
        return selected[:budget]

    # 种子保护池至少拿到 1/3 总预算（新主力种子已占用的名额算在内）。
    seed_quota = max(budget // 3, len(selected))
    reserve = min(len(rotation), seed_quota - len(selected))
    take(rotation[:reserve], budget)
    rotation = rotation[reserve:]

    if len(selected) < budget:
        take(fresh, budget)
    if len(selected) < budget:
        take(rotation, budget)
    if len(selected) < budget:
        take(tail, budget)
    return selected[:budget]


def _budget_for(version: int, requested: int):
    budget_name = "CHINA_IPV6_PROBE_BUDGET" if version == 6 else "CHINA_PROBE_BUDGET"
    if requested is None:
        requested = int(os.getenv(budget_name, DEFAULT_BUDGET_V6 if version == 6 else DEFAULT_BUDGET_V4))
    budget = max(0, int(requested))
    remaining = None
    try:
        limits = _request(API + "/limits", timeout=8.0)
        remaining = int(limits["rateLimit"]["measurements"]["create"]["remaining"])
        # 一次 IP 测量最多消耗 6 个探针额度；留 12 个余量给状态轮询/重试。
        budget = min(budget, max(0, (remaining - 12) // (PROBES_PER_ISP * 3)))
    except (OSError, ValueError, TypeError, KeyError, urllib.error.HTTPError):
        pass
    return budget, remaining


def apply_china_probes(
    rows: list,
    history_path: Path,
    version: int,
    budget=None,
    timeout: float = DEFAULT_TIMEOUT,
):
    """探测预算内的候选，并把国内运营商结果回填到所有 row 上。

    返回统计信息；任何网络错误都不会抛出，保证主流程可继续。
    """
    stats = {
        "version": version,
        "probed": 0,
        "trace_ok": 0,
        "budget": 0,
        "remaining": None,
        "errors": 0,
        "qualified": {carrier: 0 for carrier in CARRIERS},
        "cu_cm": 0,
        "tested": 0,
    }
    if not rows:
        return stats

    history_path = Path(history_path)
    history = _load_history(history_path)
    now = datetime.now(timezone.utc)
    records = _fresh_records(history, now)

    budget, remaining = _budget_for(version, budget)
    stats["budget"] = budget
    stats["remaining"] = remaining
    if remaining is not None:
        print("[china] Globalping 剩余额度: {} 探针，本轮预算: {} 个 IP".format(remaining, budget))

    if budget > 0:
        targets = _select_targets(rows, records, budget)
        for index, row in enumerate(targets, start=1):
            ip = row["ip"]
            try:
                created = _create_measurement(ip)
                measurement_id = created.get("id")
                if not measurement_id:
                    stats["errors"] += 1
                    print("[china] {}/{} {} 创建测量失败: {}".format(
                        index, len(targets), ip, str(created)[:160]))
                    continue
                measured = _wait_measurement(str(measurement_id), timeout)
                if not measured:
                    stats["errors"] += 1
                    print("[china] {}/{} {} 测量超时".format(index, len(targets), ip))
                    continue

                fresh = []
                for item in measured.get("results") or []:
                    parsed = parse_probe_result(item)
                    if parsed:
                        fresh.append({
                            "ip": ip,
                            **parsed,
                            "at": now.isoformat(timespec="seconds"),
                        })
                if fresh:
                    records = fresh + records
                    stats["probed"] += 1
                    ok_count = sum(1 for item in fresh if item.get("ok"))
                    if ok_count:
                        stats["trace_ok"] += 1
                    summary = []
                    for carrier in CARRIERS:
                        status = carrier_status([x for x in fresh if x.get("isp") == carrier])
                        if status["success_probe_count"]:
                            summary.append("{} {}ms {}".format(
                                carrier,
                                status["rtt_ms"],
                                status["colo"] or "-",
                            ))
                    if summary:
                        print("[china] {}/{} {}: {}".format(
                            index, len(targets), ip, ", ".join(summary)))
                    else:
                        codes = sorted({
                            str(item.get("status_code") or "-")
                            for item in fresh
                            if not item.get("ok")
                        })
                        print("[china] {}/{} {}: {} 个探针均未通过 HTTP trace（状态码 {}）".format(
                            index, len(targets), ip, len(fresh), "/".join(codes) or "-"))
                else:
                    stats["errors"] += 1
                    print("[china] {}/{} {}: 无中国探针结果".format(index, len(targets), ip))
            except urllib.error.HTTPError as exc:
                stats["errors"] += 1
                if exc.code == 429:
                    print("[china] Globalping 额度用尽（429），停止本轮探测")
                    break
                print("[china] {}/{} {} HTTP {}: {}".format(
                    index, len(targets), ip, exc.code, exc.reason))
            except Exception as exc:  # noqa: BLE001 - 探测失败不能影响主流程
                stats["errors"] += 1
                print("[china] {}/{} {} 失败: {}: {}".format(
                    index, len(targets), ip, type(exc).__name__, exc))
            finally:
                history["records"] = _compact_records(records)[:MAX_RECORDS]
                history["updated_at"] = now.isoformat(timespec="seconds")
                try:
                    _save_history(history_path, history)
                except OSError as exc:
                    print("[china] 保存历史失败: {}".format(exc))

    # 用历史（包含本轮新结果）回填所有候选。
    by_ip = {}
    for record in records:
        by_ip.setdefault(str(record.get("ip")), []).append(record)

    for row in rows:
        samples = by_ip.get(row["ip"], [])
        by_isp = {}
        for sample in samples:
            by_isp.setdefault(str(sample.get("isp")), []).append(sample)

        statuses = {}
        colos = {}
        for carrier in CARRIERS:
            status = carrier_status(by_isp.get(carrier, []))
            statuses[carrier] = status
            colos[carrier] = status["colo"]
            row["china_{}_rtt_ms".format(carrier.lower())] = status["rtt_ms"]
            row["china_{}_qualified".format(carrier.lower())] = status["qualified"]
            row["china_{}_tested".format(carrier.lower())] = status["probe_count"] > 0
            row["china_{}_success_probes".format(carrier.lower())] = status["success_probe_count"]

        qualified = {carrier: statuses[carrier]["qualified"] for carrier in CARRIERS}
        rtts = [statuses[c]["rtt_ms"] for c in CARRIERS if statuses[c]["rtt_ms"] is not None]
        tested = sum(1 for c in CARRIERS if by_isp.get(c))
        success = sum(1 for c in CARRIERS if statuses[c]["rtt_ms"] is not None)
        row["china_carrier_qualified"] = qualified
        row["china_colos"] = colos
        row["china_tested_isps"] = tested
        row["china_success_isps"] = success
        row["china_qualified_isps"] = sum(1 for c in CARRIERS if qualified[c])
        row["china_median_rtt_ms"] = round(statistics.median(rtts), 2) if rtts else None
        row["china_any_qualified"] = any(qualified.values())
        row["china_cu_qualified"] = qualified["CU"]
        row["china_ct_qualified"] = qualified["CT"]
        row["china_cm_qualified"] = qualified["CM"]
        row["china_cu_cm_qualified"] = qualified["CU"] and qualified["CM"]
        if qualified["CT"] and qualified["CU"] and qualified["CM"]:
            row["quality_status"] = "china_three_carrier_verified"
        elif qualified["CU"]:
            row["quality_status"] = "china_cu_verified"
        elif row["china_any_qualified"]:
            row["quality_status"] = "china_other_carrier_verified"
        elif tested:
            row["quality_status"] = "china_tested_unqualified"
        else:
            row["quality_status"] = "untested"

    stats["qualified"] = {
        carrier: sum(1 for row in rows if _carrier_qualified(row, carrier))
        for carrier in CARRIERS
    }
    stats["cu_cm"] = sum(1 for row in rows if row.get("china_cu_cm_qualified"))
    stats["tested"] = sum(1 for row in rows if row.get("china_tested_isps"))
    return stats
