"""Globalping 中国大陆运营商实测。

对候选 IP 发起 Globalping HTTP 测量，在 CN 电信 / 联通 / 移动的
eyeball-network 探针上访问 ``https://www.cloudflare.com/cdn-cgi/trace``，
记录每个运营商的 TCP RTT、TLS/TTFB/下载耗时和实际落地 colo。

合格规则：
- 同一运营商至少 2 个不同探针成功；
- 该运营商 TCP RTT 中位数 <= 300ms。

历史证据保留 7 天，按以下顺序安排本轮探测预算：
- 未测过的本机前 20 种子（新加入的本地优选立即实测）；
- 已测过但仍有运营商探针不足 2 个的候选补测（前 20 种子优先，其次成功且 RTT <=300ms 优先）；
- 全部本机种子按“最久未测 + 本地顺序”轮换验证（不再限制前 40 条）；
- 超过 96 小时的历史合格证据复测，避免到 7 天过期时消失；
- 剩余预算给未测过的新鲜源 / 恢复候选。

参考：Globalping API（https://globalping.io/docs/api.globalping.io），
以及 cmliu/edgetunnel 生态里「分运营商验证」的思路。
"""

from __future__ import annotations

import ipaddress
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
REVALIDATE_HOURS = 96     # 历史合格证据超过 96 小时安排复测
DEFAULT_BUDGET_V4 = 24
DEFAULT_BUDGET_V6 = 14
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


def _timing_ms(value):
    """把 Globalping timings 字段统一成非负毫秒；非法/缺失返回 None。"""
    if value is None:
        return None
    try:
        value = float(value)
    except (TypeError, ValueError):
        return None
    if value < 0:
        return None
    return round(value, 2)


def parse_probe_result(item: dict):
    """把 Globalping 的单探针结果转成历史记录；非中国运营商返回 None。

    Globalping HTTP 测量会返回 ``tcp`` / ``tls`` / ``firstByte`` / ``download`` /
    ``total`` 分层耗时。本项目保留 TCP RTT、TLS 握手、TTFB
    （TCP + TLS + firstByte）、下载耗时和 HTTP 总耗时，供诊断与同档排序使用。
    """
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
    tcp_ms = _timing_ms(timings.get("tcp"))
    total_ms = _timing_ms(timings.get("total"))
    tls_ms = _timing_ms(timings.get("tls"))
    first_byte_ms = _timing_ms(timings.get("firstByte"))
    download_ms = _timing_ms(timings.get("download"))
    ok = (
        result.get("status") == "finished"
        and 200 <= status_code < 400
        and trace_ok
        and tcp_ms is not None
    )
    ttfb_ms = None
    if ok and tls_ms is not None and first_byte_ms is not None:
        # TTFB = 建连 + TLS 握手 + 等待首字节（不含下载响应体）。
        ttfb_ms = round(tcp_ms + tls_ms + first_byte_ms, 2)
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
        "rtt_ms": tcp_ms if ok else None,
        "total_ms": total_ms if ok else None,
        "tls_ms": tls_ms if ok else None,
        "ttfb_ms": ttfb_ms if ok else None,
        "download_ms": download_ms if ok else None,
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
    """同一 IP + 运营商 + 探针只保留最新一条，并按时间倒序返回。

    最新的证据排前面，写入历史时 ``[:MAX_RECORDS]`` 截断会先丢掉最旧记录，
    不会因为字典插入顺序误删近期复测过的探针。
    """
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
    oldest = datetime.min.replace(tzinfo=timezone.utc)

    def at_key(row):
        return _parse_time(row.get("at", "")) or oldest

    return sorted(latest.values(), key=at_key, reverse=True)


# ---------------------------------------------------------------------------
# 合格判定
# ---------------------------------------------------------------------------


def _median_metric(samples, key):
    values = []
    for sample in samples:
        if not sample.get("ok"):
            continue
        value = sample.get(key)
        if value is None:
            continue
        try:
            values.append(float(value))
        except (TypeError, ValueError):
            continue
    return round(statistics.median(values), 2) if values else None


def carrier_status(samples: list):
    """返回某运营商最近 2 个不同探针的 RTT 中位数、分层耗时、波动和合格状态。"""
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
    rtts = [rtt for rtt, _ in successful]
    median_rtt = round(statistics.median(rtts), 2) if rtts else None
    totals = [
        float(item["total_ms"])
        for item in selected
        if item.get("ok") and item.get("total_ms") is not None
    ]
    median_total = round(statistics.median(totals), 2) if totals else None
    rtt_spread = round(max(rtts) - min(rtts), 2) if len(rtts) >= 2 else (0.0 if rtts else None)
    # 用较快探针的落地作为该运营商的代表 colo。
    colo = ""
    if successful:
        fastest = min(successful, key=lambda pair: pair[0])
        colo = fastest[1]
    return {
        "rtt_ms": median_rtt,
        "total_ms": median_total,
        "tls_ms": _median_metric(selected, "tls_ms"),
        "ttfb_ms": _median_metric(selected, "ttfb_ms"),
        "download_ms": _median_metric(selected, "download_ms"),
        "rtt_spread_ms": rtt_spread,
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


def recovery_candidates(history_path: Path, version=None, now=None, max_age_hours=None):
    """返回历史（默认 7 天，可用 ``max_age_hours`` 收窄）里至少有一个运营商实测合格的 IP。

    ``version`` 为 4 或 6 时只返回对应协议；``max_age_hours`` 不为空时只使用
    最近该小时数内的探针记录，避免恢复临近过期的陈旧证据。结果按 IP 排序，
    每项包含 ``ip``、``colo``（合格线路中较快探针的落地）、``carriers``、
    ``qualified_count``、``best_rtt_ms`` 和 ``last_at``（最近一次记录时间）。
    """
    now = now or datetime.now(timezone.utc)
    history = _load_history(Path(history_path))
    records = _fresh_records(history, now)
    if max_age_hours is not None:
        cutoff = now - timedelta(hours=max_age_hours)
        recent = []
        for record in records:
            at = _parse_time(record.get("at", ""))
            if at is not None and at >= cutoff:
                recent.append(record)
        records = recent
    by_ip = {}
    for record in records:
        ip = str(record.get("ip") or "").strip()
        if ip:
            by_ip.setdefault(ip, []).append(record)

    result = []
    for ip, samples in by_ip.items():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if version is not None and addr.version != version:
            continue
        by_isp = {}
        for sample in samples:
            isp = str(sample.get("isp") or "").upper()
            if isp:
                by_isp.setdefault(isp, []).append(sample)
        statuses = {
            carrier: carrier_status(by_isp.get(carrier, []))
            for carrier in CARRIERS
        }
        qualified = [carrier for carrier in CARRIERS if statuses[carrier]["qualified"]]
        if not qualified:
            continue
        best = None
        for carrier in qualified:
            status = statuses[carrier]
            rtt = status["rtt_ms"] if status["rtt_ms"] is not None else 999999.0
            if best is None or rtt < best[0]:
                best = (rtt, status["colo"])
        result.append({
            "ip": addr.compressed,
            "colo": (best[1] if best and best[1] else ""),
            "carriers": qualified,
            "qualified_count": len(qualified),
            "best_rtt_ms": round(best[0], 2) if best and best[0] < 999999.0 else None,
            "last_at": max(str(sample.get("at") or "") for sample in samples),
        })
    result.sort(key=lambda item: item["ip"])
    return result


def _rtt(row: dict, carrier: str):
    value = row.get("china_{}_rtt_ms".format(carrier.lower()))
    return float(value) if value is not None else None


# ---------------------------------------------------------------------------
# 探测与回填
# ---------------------------------------------------------------------------


def _select_targets(rows: list, records: list, budget: int, now=None):
    """选择本轮探测目标。

    优先级：
    1. 未测过的本机前 20 种子（新加入的本地优选立即实测）；
    2. 已测过但仍有运营商探针不足 2 个的候选补测（前 20 种子优先，其次成功且 <=300ms 优先）；
    3. 全部本机种子按最久未测 + 本地顺序轮换（不再限制前 40 条）；
    4. 国内证据接近 96 小时的历史合格候选复测，避免 7 天过期后消失；
    5. 其余预算给未测过的新鲜源 / 恢复候选。

    本地种子保护名额为总预算的一半；剩余名额优先给缺探针补测和过期复测，
    最后才给全新候选。
    """
    now = now or datetime.now(timezone.utc)
    last_tested = {}
    by_ip = {}
    for record in records:
        ip = str(record.get("ip") or "")
        if not ip:
            continue
        by_ip.setdefault(ip, []).append(record)
        at = _parse_time(record.get("at", ""))
        if at and (ip not in last_tested or at > last_tested[ip]):
            last_tested[ip] = at
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    stale_before = now - timedelta(hours=REVALIDATE_HOURS)

    profiles = {}
    for row in rows:
        ip = row["ip"]
        by_isp = {}
        for sample in by_ip.get(ip, []):
            isp = str(sample.get("isp") or "").upper()
            if isp:
                by_isp.setdefault(isp, []).append(sample)
        statuses = {
            carrier: carrier_status(by_isp.get(carrier, []))
            for carrier in CARRIERS
        }
        partial = False
        promising = False
        if by_isp:
            for carrier in CARRIERS:
                status = statuses[carrier]
                if status["probe_count"] < MIN_PROBES_PER_ISP:
                    partial = True
                    if (status["success_probe_count"] > 0
                            and status["rtt_ms"] is not None
                            and status["rtt_ms"] <= MAX_RTT_MS):
                        promising = True
        qualified_any = any(statuses[carrier]["qualified"] for carrier in CARRIERS)
        profiles[ip] = (partial, promising, qualified_any)

    urgent = []
    retest = []
    rotation = []
    refresh = []
    fresh_new = []
    for row in rows:
        ip = row["ip"]
        order = row.get("seed_order")
        partial, _, qualified_any = profiles[ip]
        tested = ip in last_tested
        if order is not None and order < 20 and not tested:
            urgent.append(row)
            continue
        if order is not None:
            rotation.append(row)
        else:
            if not tested:
                fresh_new.append(row)
            if qualified_any and tested and last_tested[ip] <= stale_before:
                refresh.append(row)
        if partial:
            retest.append(row)

    def seed_tie(row):
        if row.get("seed_order") is not None:
            return (0, row.get("seed_order", 99999))
        if row.get("source") == "recovery":
            return (1, 99999)
        return (2, 99999)

    urgent.sort(key=lambda row: (
        row.get("seed_order") if row.get("seed_order") is not None else 99999,
        row["ip"],
    ))
    retest.sort(key=lambda row: (
        0 if (row.get("seed_order") is not None
              and row.get("seed_order") < 20
              and profiles[row["ip"]][0]) else 1,
        0 if profiles[row["ip"]][1] else 1,
        last_tested.get(row["ip"], oldest),
        seed_tie(row),
        row.get("source_rank", 9),
        row["ip"],
    ))
    rotation.sort(key=lambda row: (
        last_tested.get(row["ip"], oldest),
        row.get("seed_order") if row.get("seed_order") is not None else 99999,
        row["ip"],
    ))
    refresh.sort(key=lambda row: (
        last_tested.get(row["ip"], oldest),
        row.get("source_rank", 9),
        row["ip"],
    ))
    fresh_new.sort(key=lambda row: (
        last_tested.get(row["ip"], oldest),
        row.get("source_rank", 9),
        row.get("latency") if row.get("latency") is not None else 9999.0,
        row["ip"],
    ))

    selected = []
    seen = set()

    def take(candidates, count):
        added = 0
        for row in candidates:
            if added >= count or len(selected) >= budget:
                break
            if row["ip"] in seen:
                continue
            seen.add(row["ip"])
            selected.append(row)
            added += 1
        return added

    take(urgent, budget)
    if len(selected) >= budget:
        return selected[:budget]

    retest_quota = max(1, budget // 4) if budget >= 4 else 1
    seed_quota = max(1, (budget + 1) // 2)
    refresh_quota = max(1, budget // 6) if budget >= 6 else 1

    def seed_count():
        return sum(1 for row in selected if row.get("seed_order") is not None)

    seed_need = max(0, seed_quota - seed_count())
    room_for_retest = max(0, budget - len(selected) - seed_need)
    take(retest, min(retest_quota, room_for_retest))

    seed_need = max(0, seed_quota - seed_count())
    take(rotation, seed_need)
    take(refresh, refresh_quota)
    take(fresh_new, budget - len(selected))

    # 某些分类候选不足时把剩余名额让给其他本地种子 / 补测 / 复测。
    if len(selected) < budget:
        take(retest, budget - len(selected))
    if len(selected) < budget:
        take(refresh, budget - len(selected))
    if len(selected) < budget:
        take(rotation, budget - len(selected))
    if len(selected) < budget:
        other = [row for row in rows if row["ip"] not in seen]
        other.sort(key=lambda row: (
            last_tested.get(row["ip"], oldest),
            row.get("source_rank", 9),
            row["ip"],
        ))
        take(other, budget - len(selected))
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
            row["china_{}_total_ms".format(carrier.lower())] = status["total_ms"]
            row["china_{}_tls_ms".format(carrier.lower())] = status["tls_ms"]
            row["china_{}_ttfb_ms".format(carrier.lower())] = status["ttfb_ms"]
            row["china_{}_download_ms".format(carrier.lower())] = status["download_ms"]
            row["china_{}_rtt_spread_ms".format(carrier.lower())] = status["rtt_spread_ms"]
            row["china_{}_qualified".format(carrier.lower())] = status["qualified"]
            row["china_{}_tested".format(carrier.lower())] = status["probe_count"] > 0
            row["china_{}_probes".format(carrier.lower())] = status["probe_count"]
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
