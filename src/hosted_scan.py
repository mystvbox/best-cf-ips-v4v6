"""纯托管模式：聚合国内多线实测源，输出 edgetunnel / cfnew 兼容的优选列表。

采集国内实测候选，过滤 Cloudflare 网段，做 IPv4 可达性复验，叠加本机 seed，
再用 Globalping 中国探针复测，按线路、colo、延迟排序输出。纯标准库实现。
"""

from __future__ import annotations

import argparse
import csv
import html
import ipaddress
import json
import re
import socket
import ssl
import statistics
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

# 复用本机扫描器里的 colo 映射、国旗、日志和 HTTP 工具
from scan import (
    DATA,
    ROOT,
    SSL_CTX,
    USER_AGENT,
    flag_emoji,
    http_get,
    load_colo_map,
    log,
    read_text,
    warn,
)
from china_probe import (
    MIN_PROBES_PER_ISP,
    apply_china_probes,
    recovery_candidates,
)

DEFAULT_COUNTS = (20, 50, 100)
# 恢复池每轮最多注入的候选数：只够补位/轮换，避免把 7 天历史全量倒进订阅。
DEFAULT_RECOVERY_LIMIT_V4 = 10
DEFAULT_RECOVERY_LIMIT_V6 = 5
# 国内实测订阅每轮每个协议最多输出条数，避免长尾种子稀释头部质量。
DEFAULT_VERIFIED_LIMIT_V4 = 50
DEFAULT_VERIFIED_LIMIT_V6 = 25
# 主混合订阅里 v4 与 v6 的交替比例：本机联通线路 v4 落 SJC/HKG 明显快于
# 走 LAX 的 v6，保留 v6 但降低占比（top20 = 16 v4 + 4 v6）。
MIXED_V4_PER_V6 = 4
BEIJING = timezone(timedelta(hours=8))

WETEST_URLS = {
    4: "https://www.wetest.vip/page/cloudflare/address_v4.html",
    6: "https://www.wetest.vip/page/cloudflare/address_v6.html",
}
FOURCE_URLS = (
    "https://api.4ce.cn/api/bestCFIP",
    "http://api.4ce.cn/api/bestCFIP",
)
HOSTMONIT_URL = "https://api.hostmonit.com/get_optimization_ip"
HOSTMONIT_KEY = "o1zrmHAF"
TERMUX_URLS = (
    "https://cdn.jsdelivr.net/gh/LeilaoMi/cf-termux-pick@main/best-ips.txt",
    "https://raw.githubusercontent.com/LeilaoMi/cf-termux-pick/main/best-ips.txt",
)
BESTCFIP_URLS = {
    4: (
        "https://cdn.jsdelivr.net/gh/joname1/BestCFip@main/ipv4.txt",
        "https://raw.githubusercontent.com/joname1/BestCFip/main/ipv4.txt",
    ),
    6: (
        "https://cdn.jsdelivr.net/gh/joname1/BestCFip@main/ipv6.txt",
        "https://raw.githubusercontent.com/joname1/BestCFip/main/ipv6.txt",
    ),
}

CF_IPS_API_URL = "https://api.cloudflare.com/client/v4/ips"
CF_V4_URL = "https://www.cloudflare.com/ips-v4"
CF_V6_URL = "https://www.cloudflare.com/ips-v6"

CARRIER_NAMES = {"CT": "电信", "CU": "联通", "CM": "移动", "ALL": "多线"}
CARRIER_ORDER = {"CU": 0, "CT": 1, "CM": 2, "ALL": 3, "": 4}
ASIA_COLOS = {"HKG", "SIN", "NRT", "KIX", "ICN", "TPE", "KHH", "BKK", "KUL", "SGN", "MNL"}
US_WEST_COLOS = {"LAX", "SJC", "SEA", "SFO", "PDX"}

LINE_RE = re.compile(
    r"^(\[[\da-fA-F:]+\]|[\d.]+)(?::(\d+))?(?:#(.+))?$"
)
TERMUX_RE = re.compile(
    r"^(\[[\da-fA-F:]+\]|[\d.]+):(\d+)#([A-Z]{2})-([A-Z]{3})-(\d+)ms-([\d.]+)MB(?:-old)?$"
)


# ---------------------------------------------------------------------------
# 通用解析
# ---------------------------------------------------------------------------


def parse_endpoint(line: str):
    """解析 IP[:port][#remark]，返回 (ip, port, remark) 或 None。"""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    match = LINE_RE.match(line)
    if not match:
        return None
    host = match.group(1).strip("[]")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host, int(match.group(2) or 443), (match.group(3) or "").strip()


def parse_ms(text: str):
    match = re.search(r"([\d.]+)\s*(?:ms|毫秒)", text, re.I)
    return round(float(match.group(1)), 2) if match else None


def parse_speed_mbps(text: str):
    """把 '645 kB/s' / '57.94 MB/s' / '260' 统一成 Mbps（近似）。"""
    text = text.strip()
    match = re.search(r"([\d.]+)\s*(kB/s|KB/s|MB/s|Mbps|mbps)", text)
    if match:
        value = float(match.group(1))
        unit = match.group(2).lower()
        if unit in ("kb/s",):
            return round(value * 8 / 1000, 3)
        if unit == "mb/s":
            return round(value * 8, 3)
        return round(value, 3)
    # HostMonit 的 speed 没有单位：>100 按 Mbps，否则按 MB/s
    try:
        value = float(text)
    except ValueError:
        return None
    if value > 100:
        return round(value, 3)
    return round(value * 8, 3)


def parse_country(remark: str):
    """从 '#HK 🇭🇰' / '#US-xxx' 里提取两位国家码。

    只认开头就是国家码、后面紧跟分隔符的写法，避免把 'IPDBv6-xxx'
    里的 'IP' 误当成国家。
    """
    match = re.match(r"^([A-Z]{2})(?=[-_ ]|$)", remark.strip().upper())
    return match.group(1) if match else ""


def make_row(
    ip: str,
    version: int,
    source: str,
    source_rank: int,
    carrier: str = "",
    colo: str = "",
    country: str = "",
    latency=None,
    speed_mbps=None,
    loss=None,
    updated: str = "",
    seed_order=None,
):
    carrier = (carrier or "").upper()
    colo = (colo or "").upper()
    country = (country or "").upper()
    return {
        "ip": ip,
        "version": version,
        "port": 443,
        "source": source,
        "source_rank": source_rank,
        "carrier": carrier,
        "carriers": [carrier] if carrier else [],
        "carrier_name": CARRIER_NAMES.get(carrier, carrier),
        "colo": colo,
        "country": country,
        "latency": latency,
        "speed_mbps": speed_mbps,
        "loss": loss,
        "updated": updated,
        "seed_order": seed_order,
        "runner_ok": -1,
        "runner_rounds": 0,
        "runner_ms": None,
        "runner_colo": "",
    }


# ---------------------------------------------------------------------------
# 数据源
# ---------------------------------------------------------------------------


def parse_wetest(text: str, version: int):
    rows = []
    for tr in re.findall(r"<tr>(.*?)</tr>", text, re.S):
        cells = re.findall(
            r'<td[^>]*data-label="([^"]*)"[^>]*>(.*?)</td>', tr, re.S
        )
        if not cells:
            continue
        values = {}
        for key, value in cells:
            values[key] = re.sub(r"<[^>]+>", "", html.unescape(value)).strip()
        ip = values.get("优选地址", "")
        if not ip:
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.version != version:
            continue
        line = values.get("线路名称", "")
        carrier = {"移动": "CM", "联通": "CU", "电信": "CT"}.get(line, "")
        colo = values.get("数据中心", "").upper()
        rows.append(
            make_row(
                ip=addr.compressed,
                version=version,
                source="wetest",
                source_rank=1,
                carrier=carrier,
                colo=colo,
                latency=parse_ms(values.get("往返延迟", "")),
                speed_mbps=parse_speed_mbps(values.get("峰值速度", "")),
                loss=0.0,
                updated=values.get("更新时间", ""),
            )
        )
    return rows


def fetch_wetest(version: int):
    text = http_get(WETEST_URLS[version], timeout=20, retries=2).decode(
        "utf-8", "replace"
    )
    return parse_wetest(text, version)


def parse_4ce(payload: dict):
    rows = []
    items = ((payload.get("data") or {}).get("items")) or []
    for item in items:
        ip = str(item.get("ip") or "").strip()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        line = str(item.get("line") or "").upper()
        carrier = line if line in ("CT", "CU", "CM") else ""
        rows.append(
            make_row(
                ip=addr.compressed,
                version=addr.version,
                source="4ce",
                source_rank=3,
                carrier=carrier,
                latency=float(item["latency"]) if item.get("latency") is not None else None,
                speed_mbps=parse_speed_mbps(str(item.get("speed") or "")),
                loss=float(item.get("loss") or 0) / 100.0 if item.get("loss") is not None else None,
                updated=str(item.get("checkedAt") or ""),
            )
        )
    return rows


@lru_cache(maxsize=1)
def fetch_4ce():
    last_error = None
    for url in FOURCE_URLS:
        try:
            raw = http_get(url, timeout=12, retries=1)
            payload = json.loads(raw.decode("utf-8", "replace"))
            rows = parse_4ce(payload)
            if rows:
                return rows
            last_error = RuntimeError("4ce 返回空 items")
        except Exception as exc:
            last_error = exc
    warn("4ce 获取失败或为空，跳过: {}".format(last_error))
    return []


def parse_hostmonit(payload: dict, version: int):
    rows = []
    info = payload.get("info") or {}
    for carrier, entries in info.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            ip = str(entry.get("ip") or "").strip()
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != version:
                continue
            node = str(entry.get("node") or "").upper()
            # HostMonit 的 IPv6 免费数据由欧洲 NETCUP 节点测得（延迟 3ms），
            # 对国内线路没有参考价值，直接丢弃；等它换成国内节点再自动纳入。
            if version == 6 and node == "NETCUP":
                continue
            colo = str(entry.get("colo") or "").upper()
            if colo == "DEFAULT":
                colo = ""
            rows.append(
                make_row(
                    ip=addr.compressed,
                    version=version,
                    source="hostmonit",
                    source_rank=4,
                    carrier=str(carrier).upper(),
                    colo=colo,
                    latency=float(entry["latency"]) if entry.get("latency") is not None else None,
                    speed_mbps=parse_speed_mbps(str(entry.get("speed") or "")),
                    loss=float(entry.get("loss") or 0) / 100.0 if entry.get("loss") is not None else None,
                    updated=str(entry.get("time") or ""),
                )
            )
    return rows


def fetch_hostmonit(version: int):
    body = json.dumps({"key": HOSTMONIT_KEY, "type": "v4" if version == 4 else "v6"}).encode()
    req = urllib.request.Request(
        HOSTMONIT_URL,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    payload = json.loads(
        urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "replace")
    )
    if payload.get("code") != 200:
        raise RuntimeError("HostMonit 返回异常: {}".format(str(payload)[:200]))
    return parse_hostmonit(payload, version)


def parse_termux(text: str):
    rows = []
    for line in text.splitlines():
        match = TERMUX_RE.match(line.strip())
        if not match:
            continue
        host, port, carrier, colo, latency, speed_mb = match.groups()
        addr = ipaddress.ip_address(host.strip("[]"))
        rows.append(
            make_row(
                ip=addr.compressed,
                version=addr.version,
                source="termux",
                source_rank=2,
                carrier=carrier,
                colo=colo,
                latency=float(latency),
                speed_mbps=round(float(speed_mb) * 8, 3),
                loss=0.0,
            )
        )
    return rows


@lru_cache(maxsize=1)
def fetch_termux():
    last_error = None
    for url in TERMUX_URLS:
        try:
            text = http_get(url, timeout=15, retries=1).decode("utf-8", "replace")
            rows = parse_termux(text)
            if rows:
                return rows
            last_error = RuntimeError("termux 返回空列表")
        except Exception as exc:
            last_error = exc
    raise last_error or RuntimeError("termux 获取失败")


def parse_bestcfip(text: str, version: int):
    rows = []
    for line in text.splitlines():
        parsed = parse_endpoint(line)
        if not parsed:
            continue
        host, port, remark = parsed
        addr = ipaddress.ip_address(host)
        if addr.version != version:
            continue
        country = parse_country(remark)
        # BestCFip 的 IPv6 备注只有来源标记（IPDBv6/WeTestV6/...），
        # 没有国家或 colo。未知国家的 v6 行不进入输出，避免整屏 XX。
        if version == 6 and not country:
            continue
        rows.append(
            make_row(
                ip=addr.compressed,
                version=version,
                source="bestcfip",
                source_rank=5,
                country=country,
                latency=None,
                speed_mbps=None,
                loss=None,
                updated=remark,
            )
        )
    return rows


def fetch_bestcfip(version: int):
    last_error = None
    for url in BESTCFIP_URLS[version]:
        try:
            text = http_get(url, timeout=15, retries=1).decode("utf-8", "replace")
            rows = parse_bestcfip(text, version)
            if rows:
                return rows
            last_error = RuntimeError("BestCFip 返回空列表")
        except Exception as exc:
            last_error = exc
    raise last_error or RuntimeError("BestCFip 获取失败")


def parse_seed(path: Path, version: int):
    rows = []
    if not path.exists():
        return rows
    order = 0
    for line in read_text(path).splitlines():
        parsed = parse_endpoint(line)
        if not parsed:
            continue
        host, port, remark = parsed
        addr = ipaddress.ip_address(host)
        if addr.version != version:
            continue
        rows.append(
            make_row(
                ip=addr.compressed,
                version=version,
                source="seed",
                source_rank=0,
                country=parse_country(remark),
                latency=None,
                speed_mbps=None,
                loss=0.0,
                seed_order=order,
            )
        )
        order += 1
    return rows


def _iso_timestamp(value) -> float:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0.0


def load_recovery_rows(history_path: Path, version: int, existing_ips, now=None, limit=None):
    """从 7 天历史里恢复少量最强候选，避免把历史全量倒进输出。

    按合格运营商数、最近验证时间、RTT 排序后取前 ``limit`` 条
    （默认 v4 10 / v6 5）；超过 96 小时的历史证据仍由复测调度按轮换刷新。
    """
    existing_ips = set(existing_ips or ())
    if limit is None:
        limit = DEFAULT_RECOVERY_LIMIT_V4 if version == 4 else DEFAULT_RECOVERY_LIMIT_V6
    limit = max(0, int(limit))
    if limit == 0:
        return []
    items = []
    for item in recovery_candidates(history_path, version=version, now=now):
        ip = str(item.get("ip") or "")
        if not ip or ip in existing_ips:
            continue
        items.append(item)
    items.sort(key=lambda item: (
        -int(item.get("qualified_count") or len(item.get("carriers") or [])),
        -_iso_timestamp(item.get("last_at") or ""),
        item.get("best_rtt_ms") if item.get("best_rtt_ms") is not None else 999999.0,
        item["ip"],
    ))
    rows = []
    for item in items[:limit]:
        ip = str(item["ip"])
        carriers = list(item.get("carriers") or [])
        row = make_row(
            ip=ip,
            version=version,
            source="recovery",
            source_rank=6,
            carrier=carriers[0] if carriers else "",
            colo=item.get("colo") or "",
            country="",
            updated=item.get("last_at") or "",
        )
        row["carriers"] = carriers
        row["carrier_name"] = CARRIER_NAMES.get(row["carrier"], row["carrier"])
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Cloudflare 网段过滤
# ---------------------------------------------------------------------------


def _parse_cf_net_lines(lines, version):
    nets = []
    for line in lines:
        line = str(line).strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if net.version == version:
            nets.append(net)
    return nets


def _parse_cf_api_nets(payload, version):
    key = "ipv4_cidrs" if version == 4 else "ipv6_cidrs"
    if not isinstance(payload, dict) or payload.get("success") is not True:
        raise ValueError("Cloudflare IP API 返回未成功")
    result = payload.get("result") or {}
    cidrs = result.get(key)
    if not isinstance(cidrs, list) or not cidrs:
        raise ValueError("缺少 {}".format(key))
    nets = _parse_cf_net_lines(cidrs, version)
    if not nets:
        raise ValueError("{} 无有效网段".format(key))
    return nets


def load_cf_nets():
    """优先用 Cloudflare 官方 JSON API 获取网段，失败时回退文本接口和内置副本。"""
    api_payload = None
    try:
        api_payload = json.loads(
            http_get(CF_IPS_API_URL, timeout=15, retries=2).decode("utf-8", "replace")
        )
    except Exception as exc:
        warn("刷新 Cloudflare 官方 API 网段失败（{}），回退文本接口/内置副本".format(exc))

    nets = {4: [], 6: []}
    for version, url, fallback in (
        (4, CF_V4_URL, DATA / "cf_ips_v4.txt"),
        (6, CF_V6_URL, DATA / "cf_ips_v6.txt"),
    ):
        if api_payload is not None:
            try:
                nets[version] = _parse_cf_api_nets(api_payload, version)
            except ValueError as exc:
                warn("Cloudflare 官方 API 的 IPv{} 网段不可用（{}），回退文本接口".format(version, exc))
        if not nets[version]:
            text = None
            try:
                text = http_get(url, timeout=15, retries=2).decode("utf-8", "replace")
            except Exception as exc:
                warn("刷新 Cloudflare IPv{} 文本网段失败（{}），使用内置副本".format(version, exc))
            if text:
                nets[version] = _parse_cf_net_lines(text.splitlines(), version)
            if not nets[version] and fallback.exists():
                warn("Cloudflare IPv{} 文本网段为空，使用内置副本".format(version))
                nets[version] = _parse_cf_net_lines(read_text(fallback).splitlines(), version)
        if not nets[version]:
            raise RuntimeError("Cloudflare IPv{} 网段为空".format(version))
    log("Cloudflare 官方网段: IPv4 {} 条, IPv6 {} 条".format(len(nets[4]), len(nets[6])))
    return nets


def is_cloudflare(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in nets[addr.version])


# ---------------------------------------------------------------------------
# 合并与排序
# ---------------------------------------------------------------------------


def merge_rows(rows):
    """按 IP 合并，保留信息最全的一条（有 colo > 有 carrier > 有延迟）。"""
    merged = {}
    for row in rows:
        key = row["ip"]
        old = merged.get(key)
        if old is None:
            merged[key] = dict(row)
            continue
        new = dict(old)
        # 来源优先级更高（数字更小）的保留 source / carrier / colo
        if row["source_rank"] < old["source_rank"]:
            new["source"] = row["source"]
            new["source_rank"] = row["source_rank"]
            new["carrier"] = row["carrier"] or old["carrier"]
            new["carrier_name"] = CARRIER_NAMES.get(new["carrier"], new["carrier"])
            new["colo"] = row["colo"] or old["colo"]
            new["country"] = row["country"] or old["country"]
        else:
            new["carrier"] = old["carrier"] or row["carrier"]
            new["carrier_name"] = CARRIER_NAMES.get(new["carrier"], new["carrier"])
            new["colo"] = old["colo"] or row["colo"]
            new["country"] = old["country"] or row["country"]
        # 同一个 IP 可能同时被多个线路测到（HostMonit 尤其明显），
        # 保留完整线路集合，分线路输出和排序时都能命中。
        old_carriers = old.get("carriers") or ([old["carrier"]] if old["carrier"] else [])
        new_carriers = row.get("carriers") or ([row["carrier"]] if row["carrier"] else [])
        new["carriers"] = sorted(set(old_carriers) | set(new_carriers))
        new["carrier_name"] = CARRIER_NAMES.get(new["carrier"], new["carrier"])
        # 延迟取最小，速度取最大，丢包取最小
        values = [v for v in (old["latency"], row["latency"]) if v is not None]
        new["latency"] = min(values) if values else None
        values = [v for v in (old["speed_mbps"], row["speed_mbps"]) if v is not None]
        new["speed_mbps"] = max(values) if values else None
        values = [v for v in (old["loss"], row["loss"]) if v is not None]
        new["loss"] = min(values) if values else None
        # 种子顺序保留
        if old["seed_order"] is not None:
            new["seed_order"] = old["seed_order"]
        merged[key] = new
    return list(merged.values())


def colo_rank(colo: str) -> int:
    if colo in ASIA_COLOS:
        return 0
    if colo in US_WEST_COLOS:
        return 1
    if colo:
        return 2
    return 3


def carrier_rank(carriers, preferred: str) -> int:
    carriers = [carrier for carrier in carriers if carrier]
    if not carriers:
        return 1
    if not preferred:
        return 0
    if preferred in carriers:
        return 0
    return 2


def china_rank(row, preferred: str) -> int:
    """国内实测排序：优先线路合格 > 未测 > 其他线路合格 > 优先线路实测不合格。"""
    if not preferred:
        if row.get("china_any_qualified"):
            return 0
        if not row.get("china_tested_isps"):
            return 1
        return 2
    if row.get("china_{}_qualified".format(preferred.lower())):
        return 0
    if not row.get("china_tested_isps"):
        return 1
    if not row.get("china_{}_tested".format(preferred.lower())):
        return 2 if row.get("china_any_qualified") else 3
    return 3


def seed_live_rank(row, preferred: str) -> int:
    """种子前 20 内部：优先线路实测不合格才降权；该线路本轮未测到不算失败。"""
    if row.get("seed_priority") != 0:
        return 0
    if not row.get("china_tested_isps"):
        return 0
    if preferred:
        if row.get("china_{}_qualified".format(preferred.lower())):
            return 0
        # 某运营商这轮没有探针结果（例如 CU 探针缺数据）不等于不合格，
        # 其它线路已实测合格时仍按种子顺序保留，避免新种子被误降权。
        if (not row.get("china_{}_tested".format(preferred.lower()))
                and row.get("china_any_qualified")):
            return 0
    if row.get("china_any_qualified"):
        return 1
    return 2


def _preferred_carrier_failed(row, preferred: str) -> bool:
    """优先线路是否已确认不合格；未测或探针不足 2 个时不算失败。"""
    key = preferred.lower()
    if row.get("china_{}_qualified".format(key)):
        return False
    probes = row.get("china_{}_probes".format(key))
    if probes is None:
        # 兼容没有 probes 字段的旧数据 / 精简测试行。
        return bool(row.get("china_{}_tested".format(key)))
    return probes >= MIN_PROBES_PER_ISP


def _partial_china_probe(row) -> bool:
    """是否存在已开测但探针不足 2 个的运营商（仍需补测）。"""
    for carrier in ("CU", "CT", "CM"):
        probes = row.get("china_{}_probes".format(carrier.lower()))
        if probes is not None and 0 < probes < MIN_PROBES_PER_ISP:
            return True
    return False


def seed_local_priority(row, preferred: str, seed_priority_limit: int) -> int:
    """本机前 N 个种子保留本地优先；优先线路确认不合格时才让位给其他候选。

    - 未测过、优先线路未测到、或优先线路探针不足 2 个：保留本地优先（0）；
    - 优先线路已测满 2 个探针且仍不合格：降为普通候选（1）；
    - 没有指定优先线路时：任意线路合格或仍有线路待补测则保留，
      所有已测线路都确认不合格才让位。
    """
    if row.get("source") != "seed":
        return 1
    order = row.get("seed_order")
    if order is None or order >= seed_priority_limit:
        return 1
    if not row.get("china_tested_isps"):
        return 0
    if preferred:
        return 1 if _preferred_carrier_failed(row, preferred) else 0
    if row.get("china_any_qualified"):
        return 0
    return 0 if _partial_china_probe(row) else 1


def rank_rows(rows, preferred: str, seed_priority_limit: int = 20):
    """本机种子优先保留本地顺序，但实测失败的头部种子让位给合格候选竞争。"""
    for row in rows:
        order = row.get("seed_order")
        if row["source"] == "seed" and order is not None:
            row["seed_priority"] = 0 if order < seed_priority_limit else 1
        else:
            row["seed_priority"] = 1

    def key(row):
        local = seed_local_priority(row, preferred, seed_priority_limit)
        return (
            local,
            row.get("seed_order", 0) if local == 0 else 0,
            china_rank(row, preferred),
            carrier_rank(row.get("carriers") or [], preferred),
            colo_rank(row["colo"]),
            row["source_rank"],
            row["latency"] if row["latency"] is not None else 9999,
            -(row["speed_mbps"] or 0),
            row["ip"],
        )

    return sorted(rows, key=key)


# ---------------------------------------------------------------------------
# 可达性复验（只用于 IPv4；IPv6 由国内源负责）
# ---------------------------------------------------------------------------


def probe_v4(ip: str, port: int = 443, rounds: int = 2, timeout: float = 4.0):
    times = []
    colos = []
    errors = []
    for _ in range(rounds):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        tls = None
        started = time.perf_counter()
        try:
            sock.connect((ip, port))
            tls = SSL_CTX.wrap_socket(sock, server_hostname="www.cloudflare.com")
            tls.settimeout(timeout)
            request = (
                "GET /cdn-cgi/trace HTTP/1.1\r\n"
                "Host: www.cloudflare.com\r\n"
                "User-Agent: {}\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).format(USER_AGENT)
            tls.sendall(request.encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                buf += chunk
            body = buf.decode("utf-8", "replace")
            match = re.search(r"^colo=(\w+)$", body, re.M)
            if match:
                colos.append(match.group(1).upper())
            times.append((time.perf_counter() - started) * 1000)
        except Exception as exc:
            errors.append(type(exc).__name__)
        finally:
            try:
                if tls is not None:
                    tls.close()
                else:
                    sock.close()
            except OSError:
                pass
    return {
        "ok": len(times),
        "rounds": rounds,
        "ms": round(statistics.median(times), 1) if times else None,
        "colo": ",".join(dict.fromkeys(colos)),
        "err": ",".join(dict.fromkeys(errors)),
    }


def validate_v4(rows, workers: int, timeout: float, rounds: int):
    if not rows:
        return
    log("IPv4 可达性复验: {} 个候选，{} 线程，{} 轮".format(len(rows), workers, rounds))
    completed = 0
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(probe_v4, row["ip"], row["port"], rounds, timeout): row
            for row in rows
        }
        for future in as_completed(futures):
            row = futures[future]
            try:
                result = future.result()
            except Exception as exc:
                result = {"ok": 0, "rounds": rounds, "ms": None, "colo": "", "err": type(exc).__name__}
            row["runner_ok"] = result["ok"]
            row["runner_rounds"] = result["rounds"]
            row["runner_ms"] = result["ms"]
            row["runner_colo"] = result["colo"]
            completed += 1
            if completed % 100 == 0 or completed == len(futures):
                alive = sum(1 for r in rows if r["runner_ok"] > 0)
                log("IPv4 复验进度: {}/{}，存活 {}".format(completed, len(futures), alive))


def ipv6_egress_ok(timeout: float = 3.0) -> bool:
    if not socket.has_ipv6:
        return False
    for target in ("2606:4700:7::da", "2606:4700:10::6814:1a1", "2400:cb00:2049::1"):
        try:
            with socket.create_connection((target, 443), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def validate_v6(rows, workers: int, timeout: float, rounds: int):
    if not rows:
        return
    if not ipv6_egress_ok(timeout):
        warn("runner 没有 IPv6 出口，IPv6 保留国内源实测结果（不做二次复验）")
        for row in rows:
            row["runner_ok"] = -1
            row["runner_rounds"] = 0
        return
    log("IPv6 可达性复验: {} 个候选".format(len(rows)))
    completed = 0
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(probe_v6, row["ip"], row["port"], rounds, timeout): row
            for row in rows
        }
        for future in as_completed(futures):
            row = futures[future]
            try:
                result = future.result()
            except Exception:
                result = {"ok": 0, "rounds": rounds, "ms": None, "colo": "", "err": ""}
            row["runner_ok"] = result["ok"]
            row["runner_rounds"] = result["rounds"]
            row["runner_ms"] = result["ms"]
            row["runner_colo"] = result["colo"]
            completed += 1
            if completed % 100 == 0 or completed == len(futures):
                alive = sum(1 for r in rows if r["runner_ok"] > 0)
                log("IPv6 复验进度: {}/{}，存活 {}".format(completed, len(futures), alive))


def probe_v6(ip: str, port: int = 443, rounds: int = 2, timeout: float = 4.0):
    times = []
    colos = []
    errors = []
    for _ in range(rounds):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        tls = None
        started = time.perf_counter()
        try:
            sock.connect((ip, port))
            tls = SSL_CTX.wrap_socket(sock, server_hostname="www.cloudflare.com")
            tls.settimeout(timeout)
            request = (
                "GET /cdn-cgi/trace HTTP/1.1\r\n"
                "Host: www.cloudflare.com\r\n"
                "User-Agent: {}\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).format(USER_AGENT)
            tls.sendall(request.encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                buf += chunk
            body = buf.decode("utf-8", "replace")
            match = re.search(r"^colo=(\w+)$", body, re.M)
            if match:
                colos.append(match.group(1).upper())
            times.append((time.perf_counter() - started) * 1000)
        except Exception as exc:
            errors.append(type(exc).__name__)
        finally:
            try:
                if tls is not None:
                    tls.close()
                else:
                    sock.close()
            except OSError:
                pass
    return {
        "ok": len(times),
        "rounds": rounds,
        "ms": round(statistics.median(times), 1) if times else None,
        "colo": ",".join(dict.fromkeys(colos)),
        "err": ",".join(dict.fromkeys(errors)),
    }


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------


def label_for(row, colo_map, carrier=""):
    """标注实际落地国家。

    优先用 Globalping 中国探针看到的 colo（分运营商），这样同一个 IP
    在联通/电信/移动订阅里会显示各自真实的落地；没有国内实测时再退回
    源 colo / 本机种子国家 / runner 复验 colo。
    """
    china_colos = row.get("china_colos") or {}
    order = [carrier] if carrier else ["CU", "CT", "CM"]
    for item in order:
        # 只用“该运营商实测合格”的落地，避免拿未合格线路的 colo 误导标注。
        if not row.get("china_{}_qualified".format(item.lower())):
            continue
        colo = (china_colos.get(item) or "").upper()
        if colo:
            country = colo_map.get(colo, "")
            if country:
                return "{} {}".format(country, flag_emoji(country))

    colo = row.get("colo") or ""
    country = row.get("country") or ""
    if colo:
        country = country or colo_map.get(colo, "")
        if country:
            return "{} {}".format(country, flag_emoji(country))
    if country:
        return "{} {}".format(country, flag_emoji(country))
    # 源里没有 colo/国家时，用可达性复验时实际落地的边缘节点补全。
    # 在托管 runner 上这是 runner 的落地，在本机运行时就是本机落地。
    runner_colo = (row.get("runner_colo") or "").split(",")[0].strip().upper()
    if runner_colo:
        country = colo_map.get(runner_colo, "")
        if country:
            return "{} {}".format(country, flag_emoji(country))
    # 实在不知道落地，就不要用“CN-CT”这种线路名冒充国家。
    return "CF \U0001F310"


def format_line(row, colo_map, carrier=""):
    host = "[{}]".format(row["ip"]) if row["version"] == 6 else row["ip"]
    return "{}:{}#{}".format(host, row["port"], label_for(row, colo_map, carrier))


def write_tier(path: Path, rows, count: int, colo_map, timestamp: str, family=None,
               carrier=""):
    subset = rows[:count]
    if not subset:
        return None
    if family in (4, 6):
        header = "# {} best cf ipv{} ips scanned at {}".format(len(subset), family, timestamp)
    else:
        header = "# {} best cf ips scanned at {}".format(len(subset), timestamp)
    content = [header] + [format_line(row, colo_map, carrier) for row in subset]
    path.write_text("\n".join(content) + "\n", encoding="utf-8", newline="\n")
    log("已写入 {}（{} 条）".format(path.name, len(subset)))
    return path


def interleave_mixed(v4_rows, v6_rows, v4_per_v6: int = MIXED_V4_PER_V6):
    """按比例混合 v4 / v6：每 ``v4_per_v6`` 个 v4 后插入 1 个 v6。

    本机线路 v4 明显快于走 LAX 的 v6，v4 占多数可避免一半流量落到慢节点；
    比例 <=1 时退化为严格交替（两种协议都保留）。
    """
    v4_rows = list(v4_rows)
    v6_rows = list(v6_rows)
    merged = []
    if v4_per_v6 <= 1:
        for index in range(max(len(v4_rows), len(v6_rows))):
            if index < len(v4_rows):
                merged.append(v4_rows[index])
            if index < len(v6_rows):
                merged.append(v6_rows[index])
        return merged
    v6_index = 0
    for index, row in enumerate(v4_rows):
        merged.append(row)
        if (index + 1) % v4_per_v6 == 0 and v6_index < len(v6_rows):
            merged.append(v6_rows[v6_index])
            v6_index += 1
    if v6_index < len(v6_rows):
        merged.extend(v6_rows[v6_index:])
    return merged


def alternate(v4_rows, v6_rows):
    """严格 1:1 交替，保留给旧的调用方和单元测试使用。"""
    return interleave_mixed(v4_rows, v6_rows, 1)


def write_outputs(out_dir: Path, counts, v4_rows, v6_rows, colo_map, timestamp):
    written = []
    merged = interleave_mixed(v4_rows, v6_rows)
    for n in counts:
        written.append(write_tier(out_dir / "best-cf-ip-scanned-top{}.txt".format(n), merged, n, colo_map, timestamp))

    # 单协议固定 top20，减少文件数量。
    family_count = 20
    written.append(write_tier(out_dir / "best-cf-ipv4-scanned-top{}.txt".format(family_count), v4_rows, family_count, colo_map, timestamp, family=4))
    written.append(write_tier(out_dir / "best-cf-ipv6-scanned-top{}.txt".format(family_count), v6_rows, family_count, colo_map, timestamp, family=6))
    return [path for path in written if path]


US_WEST_NON_LAX_COLOS = US_WEST_COLOS - {"LAX"}


def verified_colo_rank(colo: str, carrier: str = "") -> int:
    """国内实测订阅的落点分档。

    实测（本机联通）：联通探针落 SJC / HKG 时，本机落点与探针基本一致，
    吞吐中位数 2.9 / 1.7 Mbps；探针落 LAX 时本机同样落 LAX，中位数只有
    1.0 Mbps。因此联通列表把 HKG / SJC 放在第一档，其他非 LAX 落点第二档，
    LAX 最后。电信 / 移动没有本机对照实测，按「HKG > 亚洲 / 美西非 LAX >
    LAX > 其他远端」分档，避免 LAX 排到亚洲节点前。
    """
    colo = (colo or "").upper()
    carrier = (carrier or "").upper()
    if not colo:
        return 4
    if carrier == "CU":
        if colo in ("HKG", "SJC"):
            return 0
        if colo == "LAX":
            return 2
        return 1
    if colo == "HKG":
        return 0
    if colo in ASIA_COLOS or colo in US_WEST_NON_LAX_COLOS:
        return 1
    if colo == "LAX":
        return 2
    return 3


def _single_carrier_quality_key(row, carrier: str):
    prefix = "china_{}_".format(carrier.lower())
    rtt = row.get(prefix + "rtt_ms")
    total = row.get(prefix + "total_ms")
    spread = row.get(prefix + "rtt_spread_ms")
    colo = (row.get("china_colos") or {}).get(carrier, "")
    if not colo and row.get(prefix + "qualified"):
        # 兼容没有 china_colos 的旧行 / 精简测试行。
        colo = row.get("colo") or ""
    return (
        verified_colo_rank(colo, carrier),
        round(float(rtt), 2) if rtt is not None else 999999.0,
        -float(row.get("speed_mbps") or 0.0),
        round(float(total), 2) if total is not None else 999999.0,
        round(float(spread), 2) if spread is not None else 999999.0,
        row.get("latency") if row.get("latency") is not None else 9999.0,
        row["ip"],
    )


def _verified_sort_key(row, carrier: str = ""):
    """先按实测落点分档，再按运营商 RTT / 源速度 / HTTP 总耗时 / 波动排序。"""
    if carrier == "CU+CM":
        # 双网交集取两条线路里更差的一条：两边都要好才算好。
        return max(
            _single_carrier_quality_key(row, item)
            for item in ("CU", "CM")
        )
    if carrier:
        return _single_carrier_quality_key(row, carrier)
    qualified = [
        item for item in ("CU", "CT", "CM")
        if row.get("china_{}_qualified".format(item.lower()))
    ]
    if not qualified:
        return _single_carrier_quality_key(row, "CU")
    return min(_single_carrier_quality_key(row, item) for item in qualified)


def _verified_subset(rows, carrier: str = "", limit=None):
    if carrier == "CU+CM":
        selected = [
            row for row in rows
            if row.get("china_cu_qualified") and row.get("china_cm_qualified")
        ]
    elif carrier:
        selected = [row for row in rows if row.get("china_{}_qualified".format(carrier.lower()))]
    else:
        selected = [row for row in rows if row.get("china_any_qualified")]
    ordered = sorted(selected, key=lambda row: _verified_sort_key(row, carrier))
    if limit is not None:
        ordered = ordered[: max(0, int(limit))]
    return ordered


def write_verified_outputs(out_dir: Path, v4_rows, v6_rows, colo_map, timestamp,
                           limit_v4=DEFAULT_VERIFIED_LIMIT_V4,
                           limit_v6=DEFAULT_VERIFIED_LIMIT_V6):
    """输出只包含国内运营商实测合格 IP 的订阅（失败则清空，不沿用旧数据）。

    每种协议只保留质量最高的前若干条（默认 v4 50 / v6 25），并按 v4 在前、
    v6 在后的顺序输出：本机联通线路 v4 明显快于走 LAX 的 v6，先给 v4 可让
    只取前几条的客户端直接拿到快节点，同时仍然保留 v6 条目。
    """
    written = []
    groups = (
        ("all", "", "任意运营商", ""),
        ("cu", "CU", "联通", "CU"),
        ("ct", "CT", "电信", "CT"),
        ("cm", "CM", "移动", "CM"),
        ("cu-cm", "CU+CM", "联通+移动", ""),
    )
    for name, carrier, label, label_carrier in groups:
        v4 = _verified_subset(v4_rows, carrier, limit_v4)
        v6 = _verified_subset(v6_rows, carrier, limit_v6)
        rows = list(v4) + list(v6)
        header = "# {} best cf ips verified on China {} at {}".format(len(rows), label, timestamp)
        content = [header] + [format_line(row, colo_map, label_carrier) for row in rows]
        path = out_dir / "china-{}.txt".format(name)
        path.write_text("\n".join(content) + "\n", encoding="utf-8", newline="\n")
        written.append(path)
        if rows:
            log("已写入 {}（{} 条：v4 {} / v6 {}）".format(path.name, len(rows), len(v4), len(v6)))
        else:
            warn("{} 本轮没有合格的国内实测 IP，已写成空列表".format(path.name))
    return written


def write_diagnostics(out_dir: Path, rows, china_stats=None):
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "output" / "candidates.csv"
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "ip", "version", "port", "source", "carrier", "colo", "country",
        "latency", "speed_mbps", "loss", "runner_ok", "runner_rounds",
        "runner_ms", "runner_colo",
        "china_tested_isps", "china_success_isps", "china_qualified_isps",
        "china_any_qualified", "china_cu_qualified", "china_ct_qualified",
        "china_cm_qualified", "china_cu_cm_qualified",
        "china_cu_tested", "china_ct_tested", "china_cm_tested",
        "china_cu_success_probes", "china_ct_success_probes", "china_cm_success_probes",
        "china_ct_rtt_ms", "china_cu_rtt_ms", "china_cm_rtt_ms",
        "china_ct_total_ms", "china_cu_total_ms", "china_cm_total_ms",
        "china_ct_rtt_spread_ms", "china_cu_rtt_spread_ms", "china_cm_rtt_spread_ms",
        "china_median_rtt_ms", "china_colo_ct", "china_colo_cu", "china_colo_cm",
        "quality_status",
    ]
    flat_rows = []
    for row in rows:
        item = dict(row)
        colos = row.get("china_colos") or {}
        item["china_colo_ct"] = colos.get("CT", "")
        item["china_colo_cu"] = colos.get("CU", "")
        item["china_colo_cm"] = colos.get("CM", "")
        flat_rows.append(item)
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(flat_rows)
    log("诊断结果: {}".format(csv_path))
    if china_stats is not None:
        stats_path = out_dir / "output" / "china-probe.json"
        stats_path.write_text(
            json.dumps(china_stats, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n",
        )
        log("国内实测统计: {}".format(stats_path))
    return csv_path


def write_summary(out_dir: Path, rows, source_counts, seed_counts, started_at,
                  seed_priority=20, china_stats=None):
    def count_by(key):
        result = {}
        for row in rows:
            value = row.get(key) or ""
            result[value] = result.get(value, 0) + 1
        return result

    china_qualified = {
        carrier: sum(1 for row in rows if row.get("china_{}_qualified".format(carrier.lower())))
        for carrier in ("CU", "CT", "CM")
    }
    summary = {
        "mode": "hosted",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "started_at": started_at,
        "sources": source_counts,
        "seed": seed_counts,
        "seed_priority": seed_priority,
        "candidates": len(rows),
        "families": {
            "ipv4": sum(1 for row in rows if row["version"] == 4),
            "ipv6": sum(1 for row in rows if row["version"] == 6),
        },
        "carriers": {
            carrier: sum(1 for row in rows if carrier in (row.get("carriers") or []))
            for carrier in ("CU", "CT", "CM")
        },
        "colos": count_by("colo"),
        "runner": {
            "validated": sum(1 for row in rows if row["runner_rounds"] > 0),
            "alive": sum(1 for row in rows if row["runner_ok"] > 0),
            "unverified": sum(1 for row in rows if row["runner_ok"] == -1),
        },
        "china_probe": {
            "qualified": china_qualified,
            "cu_cm": sum(1 for row in rows if row.get("china_cu_cm_qualified")),
            "tested": sum(1 for row in rows if row.get("china_tested_isps")),
            "any_qualified": sum(1 for row in rows if row.get("china_any_qualified")),
            "stats": china_stats or {},
        },
        "notes": [
            "Globalping 中国探针负责电信/联通/移动实测；同一运营商至少 2 个不同探针成功且 RTT 中位数 <=300ms 才算合格。",
            "GitHub runner 在境外，runner 延迟只用于淘汰死 IP，不参与排序。",
            "seed/ 是本机扫描结果，每个协议前 20 个在合格时优先保留本地顺序；实测失败的种子让位给恢复池/新鲜源中的合格候选。",
            "国内实测历史保留 7 天；曾合格但当前源消失的 IP 会进入恢复池，全部本地种子参与轮换，不足 2 个探针的候选优先补测。",
            "china-* 实测列表按运营商探针落点分档（联通列表 HKG/SJC 优先、LAX 靠后），同档按 RTT > 源速度 > HTTP 总耗时 > 波动；每种协议最多 v4 50 / v6 25 条，v4 在前、v6 在后。",
            "best-cf-ip-scanned-top* 混合订阅按 4 个 v4 插 1 个 v6 输出，避免顶部一半条目都是走 LAX 的 v6；单协议文件仍按各自本地种子顺序。",
        ],
    }
    path = out_dir / "output" / "summary.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    log("汇总: {}".format(path))
    return path


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------


def china_pool(rows, limit):
    """国内探测回填候选池：全部本机种子 > 历史恢复 > 新鲜源，仍遵守池上限。"""
    seeds = [row for row in rows if row.get("source") == "seed"]
    seeds.sort(key=lambda row: row.get("seed_order") if row.get("seed_order") is not None else 99999)
    recovery = [row for row in rows if row.get("source") == "recovery"]
    recovery.sort(key=lambda row: (row.get("source_rank", 9), row["ip"]))
    fresh = [row for row in rows if row.get("source") not in ("seed", "recovery")]
    fresh.sort(key=lambda row: (
        row.get("source_rank", 9),
        row.get("latency") if row.get("latency") is not None else 9999.0,
    ))
    ordered = seeds + recovery + fresh
    seen = set()
    result = []
    for row in ordered:
        if row["ip"] in seen:
            continue
        seen.add(row["ip"])
        result.append(row)
        if len(result) >= limit:
            break
    return result


def collect_source(name, func, version, source_counts, errors):
    try:
        rows = func()
        source_counts[name] = source_counts.get(name, 0) + len(rows)
        log("{} IPv{}: {} 条".format(name, version, len(rows)))
        return rows
    except Exception as exc:
        errors[name] = "{}: {}".format(type(exc).__name__, exc)
        warn("{} IPv{} 获取失败: {}".format(name, version, exc))
        return []


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="纯托管模式：聚合国内实测源并输出优选 IP")
    parser.add_argument("--carrier", choices=("auto", "cu", "ct", "cm", "all"), default="auto",
                        help="优先线路；auto 默认按联通优先（实测你的线路是联通）")
    parser.add_argument("--counts", default=",".join(str(x) for x in DEFAULT_COUNTS),
                        help="输出档位，逗号分隔")
    parser.add_argument("--out-dir", default=str(ROOT))
    parser.add_argument("--seed-dir", default=str(ROOT / "seed"))
    parser.add_argument("--seed-priority", type=int, default=20,
                        help="每个协议本机种子优先保留数（默认 20；实测失败时由合格候选补位）")
    parser.add_argument("--no-seed", action="store_true", help="不使用 seed/ 本机种子")
    parser.add_argument("--workers", type=int, default=40)
    parser.add_argument("--timeout", type=float, default=4.0)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--no-validate", action="store_true", help="跳过 runner 可达性复验")
    parser.add_argument("--max-candidates", type=int, default=800,
                        help="参与 v4 复验的最大候选数（默认 800）")
    parser.add_argument("--no-china-probe", action="store_true",
                        help="跳过 Globalping 中国运营商实测")
    parser.add_argument("--china-budget-v4", type=int, default=None,
                        help="本轮 IPv4 国内探针 IP 数（默认读 CHINA_PROBE_BUDGET，24）")
    parser.add_argument("--china-budget-v6", type=int, default=None,
                        help="本轮 IPv6 国内探针 IP 数（默认读 CHINA_IPV6_PROBE_BUDGET，14）")
    parser.add_argument("--china-pool-v4", type=int, default=2000,
                        help="参与国内实测回填的 IPv4 候选池大小（默认 2000）")
    parser.add_argument("--china-pool-v6", type=int, default=2000,
                        help="参与国内实测回填的 IPv6 候选池大小（默认 2000）")
    args = parser.parse_args(argv)
    try:
        args.counts = sorted({int(x.strip()) for x in args.counts.split(",") if x.strip()})
    except ValueError:
        parser.error("--counts 必须是逗号分隔的整数")
    if not args.counts or args.counts[0] <= 0:
        parser.error("--counts 必须包含正整数")
    preferred = {"auto": "CU", "cu": "CU", "ct": "CT", "cm": "CM", "all": ""}[args.carrier]
    args.preferred_carrier = preferred
    return args


def main(argv=None):
    args = parse_args(argv)
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    out_dir = Path(args.out_dir).expanduser().resolve()
    seed_dir = Path(args.seed_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    nets = load_cf_nets()
    colo_map = load_colo_map()

    source_counts = {}
    errors = {}
    rows = []

    # 种子：本机扫描结果，合格时优先保留本地顺序，实测失败时让位给合格候选
    seed_counts = {}
    if args.no_seed:
        log("已跳过 seed/ 本机种子")
    else:
        for version in (4, 6):
            seed_rows = parse_seed(seed_dir / "local-v{}.txt".format(version), version)
            seed_counts["v{}".format(version)] = len(seed_rows)
            rows.extend(seed_rows)
            log("seed IPv{}: {} 条".format(version, len(seed_rows)))

    # 国内多线源
    for version in (4, 6):
        rows.extend(collect_source("wetest", lambda v=version: fetch_wetest(v), version, source_counts, errors))
        rows.extend(collect_source(
            "termux",
            lambda v=version: [row for row in fetch_termux() if row["version"] == v],
            version, source_counts, errors,
        ))
        rows.extend(collect_source(
            "4ce",
            lambda v=version: [row for row in fetch_4ce() if row["version"] == v],
            version, source_counts, errors,
        ))
        rows.extend(collect_source("hostmonit", lambda v=version: fetch_hostmonit(v), version, source_counts, errors))
        # BestCFip 的 IPv6 备注没有国家/colo，无法生成有效国旗，v6 不使用。
        if version == 4:
            rows.extend(collect_source("bestcfip", lambda: fetch_bestcfip(4), version, source_counts, errors))

    # 过滤 Cloudflare 官方段
    filtered = []
    dropped = 0
    for row in rows:
        if is_cloudflare(row["ip"], nets):
            filtered.append(row)
        else:
            dropped += 1
    log("CF 官方段过滤: 保留 {}，丢弃 {}（反代/非 CF）".format(len(filtered), dropped))

    # 合并去重
    merged = merge_rows(filtered)
    log("去重后候选: {} 条".format(len(merged)))

    # 复验
    v4_rows = [row for row in merged if row["version"] == 4]
    v6_rows = [row for row in merged if row["version"] == 6]

    if args.no_validate:
        for row in merged:
            row["runner_ok"] = -1
            row["runner_rounds"] = 0
    else:
        # 只复验前 N 个（按排序前的粗略优先级），避免耗时过长
        v4_rows.sort(key=lambda row: (row["source_rank"], row["latency"] if row["latency"] is not None else 9999))
        to_validate = v4_rows[: args.max_candidates]
        validate_v4(to_validate, args.workers, args.timeout, args.rounds)
        validate_v6(v6_rows, args.workers, args.timeout, args.rounds)

        # 复验失败的 IPv4 丢掉；如果全失败，保留（可能是 runner 网络问题）
        alive_v4 = [row for row in v4_rows if row["runner_ok"] > 0]
        if alive_v4:
            dropped_v4 = len(v4_rows) - len(alive_v4)
            if dropped_v4:
                log("IPv4 复验淘汰: {} 条".format(dropped_v4))
            v4_rows = alive_v4
        else:
            warn("IPv4 复验全部失败，保留源数据（请检查 runner 网络）")
            for row in v4_rows:
                row["runner_ok"] = -1

    # 历史恢复池：7 天内曾在中国探针实测合格、但当前种子和新鲜源已不再包含的
    # 少量候选；每轮按合格运营商数/最近验证时间/RTT 限量注入，避免历史全量写进订阅。
    existing_ips = {row["ip"] for row in merged}
    recovered_total = 0
    for version, target_rows in ((4, v4_rows), (6, v6_rows)):
        history_path = out_dir / "state" / "china-history-v{}.json".format(version)
        recovered = load_recovery_rows(history_path, version, existing_ips)
        if recovered:
            target_rows.extend(recovered)
            recovered_total += len(recovered)
            log("历史恢复 IPv{}: {} 条（7 天内实测合格，限量取优）".format(version, len(recovered)))
    if recovered_total:
        source_counts["recovery"] = recovered_total

    # 国内运营商实测：Globalping 中国电信/联通/移动探针。
    # 放在 runner 复验之后，避免把额度花在已确认死亡的 IPv4 上。
    china_stats = None
    if args.no_china_probe:
        log("已跳过 Globalping 国内实测")
    else:
        china_stats = {}
        for version, pool, budget in (
            (4, china_pool(v4_rows, args.china_pool_v4), args.china_budget_v4),
            (6, china_pool(v6_rows, args.china_pool_v6), args.china_budget_v6),
        ):
            log("国内实测 IPv{}: 候选池 {} 条".format(version, len(pool)))
            china_stats["v{}".format(version)] = apply_china_probes(
                pool,
                out_dir / "state" / "china-history-v{}.json".format(version),
                version,
                budget,
            )

    # 排序
    v4_ranked = rank_rows(v4_rows, args.preferred_carrier, args.seed_priority)
    v6_ranked = rank_rows(v6_rows, args.preferred_carrier, args.seed_priority)
    all_ranked = rank_rows(v4_rows + v6_rows, args.preferred_carrier, args.seed_priority)

    # 输出
    timestamp = datetime.now(BEIJING).strftime("%Y-%m-%d %H:%M")
    write_outputs(out_dir, args.counts, v4_ranked, v6_ranked, colo_map, timestamp)
    write_verified_outputs(out_dir, v4_ranked, v6_ranked, colo_map, timestamp)
    write_diagnostics(out_dir, all_ranked, china_stats)
    write_summary(out_dir, all_ranked, source_counts, seed_counts, started_at,
                  args.seed_priority, china_stats)

    print()
    log("扫描完成：IPv4 {} 条，IPv6 {} 条，候选 {} 条".format(len(v4_ranked), len(v6_ranked), len(all_ranked)))
    if v4_ranked:
        top = v4_ranked[0]
        log("IPv4 首选: {} {}".format(top["ip"], label_for(top, colo_map)))
    if v6_ranked:
        top = v6_ranked[0]
        log("IPv6 首选: {} {}".format(top["ip"], label_for(top, colo_map)))
    if errors:
        log("失败源: {}".format(json.dumps(errors, ensure_ascii=False)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
