#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cloudflare 优选 IP 扫描器（IPv4 + IPv6）

思路：
1. 生成 Cloudflare 官方 IPv4 段中的随机 /24 样本；
2. 生成 Cloudflare 实测可用 IPv6 /48 段中的随机地址样本；
3. 调用 XIU2/CloudflareSpeedTest 做 TCPing 延迟测速（-dd，只测延迟，不下载）；
4. 对延迟最低的一批 IP 发 HTTPS 请求，从 /cdn-cgi/trace 读取 Cloudflare 边缘 colo；
5. 对入选候选追加 TLS/HTTP 复测轮次，用中位数与波动降低单次测量噪声（参考 ahang39/router、SamNet-dev/cfray 的分阶段复测思路）；
6. 用 Cloudflare 官方 colo 数据把 colo 映射成国家代码，生成带国旗的优选列表。

输出格式兼容 Cmliu/edgetunnel、byJoey/cfnew：
    104.18.34.38:443#SG 🇸🇬
    [2606:4700:10::1]:443#SG 🇸🇬

只依赖 Python 标准库；CFST 不存在时会自动下载固定版本。
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import ipaddress
import json
import os
import platform
import random
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = Path(__file__).resolve().parent
DATA = SRC / "data"

CFST_VERSION = "v2.3.5"
V4_URL = "https://www.cloudflare.com/ips-v4"
V6_URL = "https://raw.githubusercontent.com/XIU2/CloudflareSpeedTest/master/ipv6.txt"
COLOS_URL = "https://cloudflare.com/data/cloudflare-colos.json"
TRACE_HOST = "speed.cloudflare.com"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
DEFAULT_COUNTS = (20, 50, 100, 200, 400)
# 混合订阅每 4 个 IPv4 插 1 个 IPv6，与托管扫描输出保持一致。
MIXED_V4_PER_V6 = 4

# TLS 排序时的 colo 偏好：亚洲节点优先，美西次之，其他更后。
# 惩罚值不是硬门槛，只是让“TLS 略慢但落地 HKG/SIN”的 IP 有机会排到前面。
ASIA_COLOS = {
    "HKG", "SIN", "NRT", "KIX", "ICN", "TPE", "KHH",
    "BKK", "KUL", "SGN", "MNL", "HGH", "PVG", "PEK",
}
US_WEST_COLOS = {"LAX", "SJC", "SEA", "SFO", "PDX"}


def colo_penalty(colo: str) -> float:
    colo = (colo or "").upper()
    if colo in ASIA_COLOS:
        return 0.0
    if colo in US_WEST_COLOS:
        return 80.0
    if colo:
        return 150.0
    return 120.0

# 官方 colo 数据加载失败时的最小兜底
FALLBACK_COLOS = {
    "SIN": "SG", "HKG": "HK", "NRT": "JP", "KIX": "JP", "ICN": "KR",
    "TPE": "TW", "KHH": "TW", "LAX": "US", "SJC": "US", "SEA": "US",
    "FRA": "DE", "AMS": "NL", "LHR": "GB", "CDG": "FR", "SYD": "AU",
    "BOM": "IN", "BKK": "TH", "KUL": "MY", "SGN": "VN", "MNL": "PH",
    "DXB": "AE", "IST": "TR", "WAW": "PL", "MAD": "ES", "MXP": "IT",
    "SFO": "US", "DFW": "US", "ORD": "US", "IAD": "US", "MIA": "US",
    "YYZ": "CA", "YVR": "CA", "GRU": "BR", "SCL": "CL", "JNB": "ZA",
}

SSL_CTX = ssl.create_default_context()

# Windows 控制台/计划任务默认可能是 GBK/cp1252，统一成 UTF-8，避免 emoji 写入日志时报错
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def log(message: str) -> None:
    print("[{}] {}".format(dt.datetime.now().strftime("%H:%M:%S"), message), flush=True)


def warn(message: str) -> None:
    print("[{}] WARNING: {}".format(dt.datetime.now().strftime("%H:%M:%S"), message), flush=True)


def http_get(url: str, timeout: int = 30, retries: int = 3) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"}
    )
    last_error = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as exc:
            last_error = exc
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
    raise last_error


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig", errors="replace")


def parse_networks(text: str, version: int):
    nets = []
    seen = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if net.version != version or net in seen:
            continue
        seen.add(net)
        nets.append(net)
    return nets


def load_prefixes(family: int, refresh: bool):
    fallback = DATA / ("cf_ips_v4.txt" if family == 4 else "cf_ipv6_prefixes.txt")
    text = None
    if refresh:
        url = V4_URL if family == 4 else V6_URL
        try:
            if family == 4:
                text = http_get(url, timeout=20, retries=2).decode("utf-8", "replace")
            else:
                # XIU2 的列表在 GitHub raw 上，国内偶尔超时；失败就用内置副本，不必久等
                text = http_get(url, timeout=10, retries=1).decode("utf-8", "replace")
            log("已刷新 IPv{} 段列表: {}".format(family, url))
        except Exception as exc:
            warn("刷新 IPv{} 段失败（{}），使用仓库内置列表".format(family, exc))
    if not text:
        if not fallback.exists():
            raise RuntimeError("找不到内置 IPv{} 段文件: {}".format(family, fallback))
        text = read_text(fallback)
    nets = parse_networks(text, family)
    if not nets:
        raise RuntimeError("IPv{} 段列表为空".format(family))
    log("IPv{} 段数量: {}".format(family, len(nets)))
    return nets


def build_v4_candidates(nets, limit: int, rng: random.Random):
    """每个 /24 随机取一个 IP（和 CFST 默认行为一致）。"""
    units = []
    for net in nets:
        if net.prefixlen < 24:
            units.extend(net.subnets(new_prefix=24))
        else:
            units.append(net)
    units = list(dict.fromkeys(units))
    rng.shuffle(units)
    if limit and limit < len(units):
        units = units[:limit]
    out = []
    for unit in units:
        lo = int(unit.network_address)
        hi = int(unit.broadcast_address)
        value = rng.randrange(lo + 1, hi) if hi - lo > 2 else lo
        out.append(str(ipaddress.ip_address(value)))
    return out


def build_v6_candidates(nets, limit: int, rng: random.Random):
    """只使用实测可用的 /48 段，每个段轮询分配，生成固定数量的随机地址。"""
    pools = [n for n in nets if n.prefixlen >= 48]
    if not pools:
        pools = [n for n in nets if n.prefixlen > 32]
    if not pools:
        raise RuntimeError("IPv6 列表中没有可用的 /48 段")
    if limit <= 0:
        limit = 1500
    rng.shuffle(pools)
    out = []
    for i in range(limit):
        net = pools[i % len(pools)]
        host_bits = 128 - net.prefixlen
        value = int(net.network_address) | rng.getrandbits(host_bits)
        out.append(str(ipaddress.ip_address(value)))
    rng.shuffle(out)
    return out


def platform_asset():
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        os_name, ext = "windows", ".zip"
    elif system == "linux":
        os_name, ext = "linux", ".tar.gz"
    elif system == "darwin":
        os_name, ext = "darwin", ".zip"
    else:
        raise RuntimeError("不支持的系统: {}".format(system))

    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    elif machine in ("i386", "i686", "x86"):
        arch = "386"
    else:
        raise RuntimeError("不支持的 CPU 架构: {}".format(machine))
    return "cfst_{}_{}{}".format(os_name, arch, ext)


def find_cfst(explicit: str):
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if path.is_file():
            return path
        raise RuntimeError("指定的 CFST 不存在: {}".format(path))

    candidates = [
        ROOT / "tools" / "cfst" / "cfst.exe",
        ROOT / "tools" / "cfst" / "cfst",
        ROOT / "cfst.exe",
        ROOT / "cfst",
    ]
    for path in candidates:
        if path.is_file():
            return path
    which = shutil.which("cfst")
    if which:
        return Path(which)
    return None


def ensure_cfst(explicit: str, version: str):
    path = find_cfst(explicit)
    if path:
        log("使用 CFST: {}".format(path))
        return path

    asset = platform_asset()
    url = "https://github.com/XIU2/CloudflareSpeedTest/releases/download/{}/{}".format(
        version, asset
    )
    dest = ROOT / "tools" / "cfst"
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest / asset
    log("未找到 CFST，正在下载 {} ...".format(url))
    try:
        data = http_get(url, timeout=120)
    except Exception as exc:
        raise RuntimeError(
            "下载 CFST 失败: {}。可手动下载 {} 解压到 {}，或用 --cfst 指定路径。".format(
                exc, url, dest
            )
        )
    archive.write_bytes(data)
    if asset.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
    else:
        with tarfile.open(archive, "r:gz") as tf:
            tf.extractall(dest)
    archive.unlink(missing_ok=True)

    for name in ("cfst.exe", "cfst"):
        candidate = dest / name
        if candidate.is_file():
            if os.name != "nt":
                candidate.chmod(0o755)
            log("CFST 已就绪: {}".format(candidate))
            return candidate
    raise RuntimeError("CFST 解压后没有找到可执行文件: {}".format(dest))


def parse_cfst_csv(path: Path):
    rows = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        try:
            header = [h.strip() for h in next(reader)]
        except StopIteration:
            return rows

        def find_col(*keys):
            for i, name in enumerate(header):
                if all(k in name for k in keys):
                    return i
            return None

        ip_idx = find_col("IP")
        delay_idx = find_col("延迟")
        loss_idx = find_col("丢包")
        if ip_idx is None or delay_idx is None:
            raise RuntimeError("无法识别 CFST CSV 表头: {}".format(header))

        for rec in reader:
            if len(rec) <= max(ip_idx, delay_idx):
                continue
            ip = rec[ip_idx].strip()
            try:
                delay = float(rec[delay_idx])
            except (TypeError, ValueError):
                continue
            loss = 1.0
            if loss_idx is not None and len(rec) > loss_idx:
                try:
                    loss = float(rec[loss_idx])
                except (TypeError, ValueError):
                    pass
            rows.append({"ip": ip, "delay": delay, "loss": loss})
    rows.sort(key=lambda item: (item["delay"], item["loss"]))
    return rows


def run_cfst(cfst: Path, family: str, candidates, work_dir: Path, args):
    if not candidates:
        return []
    input_path = work_dir / "candidates-{}.txt".format(family)
    output_path = work_dir / "result-{}.csv".format(family)
    input_path.write_text("\n".join(candidates) + "\n", encoding="utf-8", newline="\n")
    if output_path.exists():
        output_path.unlink()

    cmd = [
        str(cfst),
        "-f", str(input_path),
        "-dd",
        "-p", "0",
        "-o", str(output_path),
        "-n", str(args.threads),
        "-t", str(args.ping_times),
        "-tp", str(args.scan_port),
        "-tl", "9999",
        "-tlr", "1",
    ]
    log("开始 IP{} 延迟测速：{} 个候选，{} 线程，{} 次探测".format(
        family, len(candidates), args.threads, args.ping_times
    ))
    started = time.time()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(work_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=args.cfst_timeout,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("CFST IP{} 测速超时（{} 秒）".format(family, args.cfst_timeout))

    output = proc.stdout.decode("utf-8", "replace") if proc.stdout else ""
    if proc.returncode != 0:
        tail = "\n".join(output.strip().splitlines()[-12:])
        raise RuntimeError("CFST 退出码 {}：\n{}".format(proc.returncode, tail))

    rows = parse_cfst_csv(output_path)
    log("IP{} 测速完成：{}/{} 可用，耗时 {:.0f} 秒".format(
        family, len(rows), len(candidates), time.time() - started
    ))
    return rows


def ipv6_egress_ok(timeout: float = 3.0) -> bool:
    if not socket.has_ipv6:
        return False
    targets = []
    try:
        infos = socket.getaddrinfo(TRACE_HOST, 443, socket.AF_INET6, socket.SOCK_STREAM)
        targets.extend(info[4][0] for info in infos)
    except OSError:
        pass
    targets.extend([
        "2606:4700:7::da",
        "2606:4700:10::6814:1a1",
        "2400:cb00:2049::1",
    ])
    seen = set()
    for target in targets:
        if target in seen:
            continue
        seen.add(target)
        try:
            with socket.create_connection((target, 443), timeout=timeout):
                log("IPv6 出口检测通过: {}".format(target))
                return True
        except OSError:
            continue
    return False


def load_colo_map():
    mapping = dict(FALLBACK_COLOS)
    cache = DATA / "cloudflare-colos.json"
    try:
        text = None
        try:
            text = http_get(COLOS_URL, timeout=20).decode("utf-8", "replace")
        except Exception as exc:
            warn("刷新 Cloudflare colo 数据失败（{}），使用内置数据".format(exc))
        if not text:
            text = read_text(cache)
        data = json.loads(text)
        for item in data:
            iata = str(item.get("iata", "")).strip().upper()
            cca2 = str(item.get("cca2", "")).strip().upper()
            if iata and len(cca2) == 2:
                mapping[iata] = cca2
        log("已加载 colo 映射: {} 条".format(len(mapping)))
    except Exception as exc:
        warn("加载 colo 映射失败（{}），仅使用兜底映射".format(exc))
    return mapping


def fetch_colo(ip: str, timeout: float):
    """返回 (colo, TLS 握手+HTTP 响应耗时)。

    colo 如 LAX/SIN/HKG；耗时只在 443/TLS 成功时记录，用于按真实
    TLS 体验排序（TCPing 快的 IP 不一定 TLS 更快）。
    """
    for use_tls, port in ((True, 443), (False, 80)):
        started = time.perf_counter()
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
            try:
                if use_tls:
                    sock = SSL_CTX.wrap_socket(raw, server_hostname=TRACE_HOST)
                else:
                    sock = raw
                try:
                    sock.settimeout(timeout)
                    request = (
                        "GET /cdn-cgi/trace HTTP/1.1\r\n"
                        "Host: {}\r\n"
                        "User-Agent: {}\r\n"
                        "Accept: */*\r\n"
                        "Connection: close\r\n\r\n"
                    ).format(TRACE_HOST, USER_AGENT)
                    sock.sendall(request.encode("ascii"))
                    buf = b""
                    while len(buf) < 16384:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                        if b"colo=" in buf:
                            break
                finally:
                    sock.close()
            finally:
                if use_tls:
                    raw.close()
            text = buf.decode("utf-8", "replace")
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1) if use_tls else None
            match = re.search(r"(?:^|\n)colo=([A-Za-z0-9]{3,4})\s*(?:\n|$)", text)
            if match:
                return match.group(1).upper(), elapsed_ms
            match = re.search(r"(?im)^cf-ray:\s*[0-9a-f]+-([A-Z]{3})\s*$", text)
            if match:
                return match.group(1).upper(), elapsed_ms
        except Exception:
            pass
        time.sleep(0.15)
    return None, None


def _finalize_confirmation(item, tls_samples, colos, attempts):
    """写入复测结果：TLS 耗时取中位数，colo 取多数票（平票保留首次结果）。"""
    item["tls_attempts"] = attempts
    item["tls_rounds"] = len(tls_samples)
    if tls_samples:
        item["tls_ms"] = round(statistics.median(tls_samples), 1)
        item["tls_spread_ms"] = (
            round(max(tls_samples) - min(tls_samples), 1)
            if len(tls_samples) >= 2 else 0.0
        )
    else:
        item["tls_ms"] = None
        item["tls_spread_ms"] = None
    counts = Counter(colo for colo in colos if colo)
    if counts:
        # Counter 保持首次出现顺序，因此票数相同时仍保留首轮 colo。
        item["colo"] = counts.most_common(1)[0][0]


def _confirm_entry(item, rounds, timeout):
    tls_samples = []
    if item.get("tls_ms") is not None:
        tls_samples.append(float(item["tls_ms"]))
    colos = [item.get("colo") or ""]
    attempts = 1
    for _ in range(rounds):
        attempts += 1
        try:
            colo, elapsed = fetch_colo(item["ip"], timeout)
        except Exception:  # noqa: BLE001 - 单次复测失败不能影响其它候选
            colo, elapsed = None, None
        if colo:
            colos.append(colo)
        if elapsed is not None:
            tls_samples.append(float(elapsed))
    _finalize_confirmation(item, tls_samples, colos, attempts)
    return item


def confirm_entries(entries, rounds=0, workers=24, timeout=3.0):
    """对已识别 colo 的候选追加 TLS/HTTP 复测，降低单次测量噪声。

    参照 ahang39/router 的“初筛后多轮复测”和 SamNet-dev/cfray 的渐进式测速：
    只对通过初筛的候选追加 ``rounds`` 轮请求，TLS 耗时取所有成功轮次的中位数，
    波动取极差，colo 取多数票。默认 1 轮（共 2 次观测）；传 0 关闭。
    """
    entries = list(entries)
    if not entries:
        return []
    rounds = max(0, int(rounds))
    # 先写入单轮默认值，保证复测异常时条目仍可排序和输出。
    for item in entries:
        tls_samples = [float(item["tls_ms"])] if item.get("tls_ms") is not None else []
        _finalize_confirmation(item, tls_samples, [item.get("colo") or ""], 1)
    if rounds <= 0:
        return entries

    log("TLS/HTTP 稳定性复测: {} 条候选，追加 {} 轮，{} 线程".format(
        len(entries), rounds, workers))
    completed = 0
    with ThreadPoolExecutor(max_workers=max(1, int(workers))) as executor:
        futures = {
            executor.submit(_confirm_entry, item, rounds, timeout): item
            for item in entries
        }
        for future in as_completed(futures):
            try:
                future.result()
            except Exception as exc:  # noqa: BLE001
                warn("复测异常（{}）: {}".format(type(exc).__name__, exc))
            completed += 1
            if completed % 100 == 0 or completed == len(entries):
                log("TLS 复测进度: {}/{}".format(completed, len(entries)))
    return entries


def enrich(rows, need: int, workers: int, timeout: float, colo_map, confirm_rounds: int = 1):
    good = []
    failed = 0
    pos = 0
    while len(good) < need and pos < len(rows):
        batch = rows[pos:pos + max(workers * 2, 64)]
        pos += len(batch)
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [(row, executor.submit(fetch_colo, row["ip"], timeout)) for row in batch]
            for row, future in futures:
                try:
                    result = future.result()
                except Exception:
                    result = (None, None)
                colo, tls_ms = result if result else (None, None)
                if not colo:
                    failed += 1
                    continue
                item = dict(row)
                item["colo"] = colo
                item["country"] = colo_map.get(colo, "XX")
                item["tls_ms"] = tls_ms
                good.append(item)
        log("边缘 colo 识别进度: {}/{}（失败 {}）".format(len(good), need, failed))
        if failed > max(50, need) and len(good) < need // 2:
            raise RuntimeError(
                "colo 识别失败率过高，请检查本机能否访问 {}:443".format(TRACE_HOST)
            )

    # 对通过初筛的候选追加复测；用中位数压低偶发慢握手，波动只作同耗时兜底。
    confirm_entries(good, confirm_rounds or 0, workers, timeout)

    # TCPing 只测 SYN-ACK；真正影响 edgetunnel 的是 TLS 握手 + HTTP 首包。
    # 这里用 colo 探测时顺带测到的耗时排序，避免“TCPing 快但 TLS 慢”的 IP 占据头部。
    def sort_key(item):
        tls_ms = item.get("tls_ms")
        spread = item.get("tls_spread_ms")
        if tls_ms is None:
            return (
                1, 99999.0, 99999.0, 99999.0,
                item.get("delay", 99999.0), item.get("loss", 1.0),
            )
        return (
            0,
            tls_ms + colo_penalty(item.get("colo", "")),
            tls_ms,
            spread if spread is not None else 99999.0,
            item.get("delay", 99999.0),
            item.get("loss", 1.0),
        )

    good.sort(key=sort_key)
    return good[:need]


def flag_emoji(country: str) -> str:
    if country == "XX" or len(country) != 2 or not country.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in country.upper())


def format_entries(entries, ports):
    lines = []
    for i, item in enumerate(entries):
        port = ports[i % len(ports)]
        host = "[{}]".format(item["ip"]) if ":" in item["ip"] else item["ip"]
        lines.append("{}:{}#{} {}".format(
            host, port, item["country"], flag_emoji(item["country"])
        ))
    return lines


def write_tier(path: Path, header: str, entries, ports):
    content = [header] + format_entries(entries, ports)
    path.write_text("\n".join(content) + "\n", encoding="utf-8", newline="\n")
    log("已写入 {}（{} 条）".format(path.name, len(entries)))


def interleave_mixed(v4_entries, v6_entries, v4_per_v6: int = MIXED_V4_PER_V6):
    """按比例混合 v4 / v6：每 ``v4_per_v6`` 个 v4 后插入 1 个 v6。

    与托管扫描 ``best-cf-ip-scanned-top*`` 保持一致；比例 <=1 时严格交替。
    """
    v4_entries = list(v4_entries)
    v6_entries = list(v6_entries)
    merged = []
    if v4_per_v6 <= 1:
        for index in range(max(len(v4_entries), len(v6_entries))):
            if index < len(v4_entries):
                merged.append(v4_entries[index])
            if index < len(v6_entries):
                merged.append(v6_entries[index])
        return merged
    v6_index = 0
    for index, row in enumerate(v4_entries):
        merged.append(row)
        if (index + 1) % v4_per_v6 == 0 and v6_index < len(v6_entries):
            merged.append(v6_entries[v6_index])
            v6_index += 1
    if v6_index < len(v6_entries):
        merged.extend(v6_entries[v6_index:])
    return merged


def write_outputs(out_dir: Path, counts, v4_entries, v6_entries, ports, timestamp):
    written = []
    if v4_entries:
        for n in counts:
            subset = v4_entries[:n]
            if not subset:
                continue
            path = out_dir / "best-cf-ipv4-scanned-top{}.txt".format(n)
            write_tier(
                path,
                "# {} best cf ipv4 ips scanned at {}".format(len(subset), timestamp),
                subset,
                ports,
            )
            written.append(path)

    if v6_entries:
        for n in counts:
            subset = v6_entries[:n]
            if not subset:
                continue
            path = out_dir / "best-cf-ipv6-scanned-top{}.txt".format(n)
            write_tier(
                path,
                "# {} best cf ipv6 ips scanned at {}".format(len(subset), timestamp),
                subset,
                ports,
            )
            written.append(path)

    # 混合文件按每 4 个 v4 插 1 个 v6，保证订阅里两种协议都有；
    # 各自内部已经按 TLS/colo 复测结果排序，v4 优先避免慢速 v6 占据头部。
    merged = interleave_mixed(v4_entries, v6_entries)
    if merged:
        for n in counts:
            subset = merged[:n]
            if not subset:
                continue
            path = out_dir / "best-cf-ip-scanned-top{}.txt".format(n)
            write_tier(
                path,
                "# {} best cf ips scanned at {}".format(len(subset), timestamp),
                subset,
                ports,
            )
            written.append(path)
    return written


def write_seed(seed_dir: Path, counts, v4_entries, v6_entries, ports, timestamp):
    """把本机实测结果保存为种子，供纯托管模式优先使用。"""
    seed_dir.mkdir(parents=True, exist_ok=True)
    limit = max(counts)
    written = []
    for version, entries in ((4, v4_entries), (6, v6_entries)):
        if not entries:
            continue
        subset = entries[:limit]
        path = seed_dir / "local-v{}.txt".format(version)
        write_tier(
            path,
            "# {} best cf ipv{} ips scanned at {}".format(len(subset), version, timestamp),
            subset,
            ports,
        )
        written.append(path)
    return written


def write_diagnostics(work_dir: Path, v4_entries, v6_entries):
    path = work_dir / "scan-result.csv"
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "family", "ip", "delay_ms", "tls_ms", "tls_rounds", "tls_attempts",
            "tls_spread_ms", "loss", "colo", "country",
        ])
        for family, entries in (("v4", v4_entries), ("v6", v6_entries)):
            for item in entries:
                writer.writerow([
                    family, item["ip"], "{:.2f}".format(item["delay"]),
                    item.get("tls_ms", ""), item.get("tls_rounds", ""),
                    item.get("tls_attempts", ""), item.get("tls_spread_ms", ""),
                    "{:.2f}".format(item["loss"]),
                    item.get("colo", ""), item.get("country", ""),
                ])
    log("诊断结果: {}".format(path))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="扫描 Cloudflare 优选 IPv4 + IPv6，输出 edgetunnel/cfnew 兼容格式"
    )
    parser.add_argument("--family", choices=("both", "v4", "v6"), default="both")
    parser.add_argument("--counts", default=",".join(str(x) for x in DEFAULT_COUNTS),
                        help="输出档位，逗号分隔（默认 20,50,100,200,400）")
    parser.add_argument("--v4-samples", type=int, default=0,
                        help="IPv4 随机 /24 样本数，0 表示全部（约 5955 个）")
    parser.add_argument("--v6-samples", type=int, default=1500,
                        help="IPv6 随机地址数（默认 1500）")
    parser.add_argument("--threads", type=int, default=200, help="CFST 测速线程（默认 200）")
    parser.add_argument("--ping-times", type=int, default=4, help="每个 IP 探测次数（默认 4）")
    parser.add_argument("--scan-port", type=int, default=443, help="测速端口（默认 443）")
    parser.add_argument("--ports", default="443",
                        help="输出端口，多个用逗号分隔并轮换（默认 443）")
    parser.add_argument("--enrich", type=int, default=500,
                        help="识别 colo 的 IP 数量，至少为最大档位（默认 500）")
    parser.add_argument("--colo-workers", type=int, default=24, help="colo 识别并发（默认 24）")
    parser.add_argument("--colo-timeout", type=float, default=3.0, help="单次 colo 请求超时秒数")
    parser.add_argument("--confirm-rounds", type=int, default=1,
                        help="入围候选追加的 TLS/HTTP 复测轮数（默认 1，共 2 次取中位数；0 关闭）")
    parser.add_argument("--out-dir", default=str(ROOT), help="输出目录（默认仓库根目录）")
    parser.add_argument("--work-dir", default=str(ROOT / "work"), help="临时文件目录")
    parser.add_argument("--update-seed", action="store_true",
                        help="把本次本机扫描结果写入 seed/，供纯托管模式优先使用")
    parser.add_argument("--seed-dir", default=str(ROOT / "seed"),
                        help="种子目录（默认 seed/）")
    parser.add_argument("--cfst", default=os.environ.get("CFST_BIN", ""),
                        help="CFST 可执行文件路径，默认自动查找/下载")
    parser.add_argument("--cfst-version", default=CFST_VERSION)
    parser.add_argument("--cfst-timeout", type=int, default=3600, help="CFST 超时秒数")
    parser.add_argument("--no-refresh-prefixes", action="store_true",
                        help="不联网刷新 IPv4 段，直接用仓库内置列表")
    parser.add_argument("--refresh-v6", action="store_true",
                        help="联网刷新 IPv6 段列表（默认使用仓库内置副本）")
    parser.add_argument("--no-colo", action="store_true",
                        help="跳过 colo 识别（输出国家为 XX）")
    parser.add_argument("--seed", type=int, default=None, help="随机种子，便于复现")
    parser.add_argument("--tz-offset", type=float, default=8, help="标题时区偏移（默认 +8）")
    args = parser.parse_args(argv)

    try:
        args.counts = sorted({int(x.strip()) for x in args.counts.split(",") if x.strip()})
    except ValueError:
        parser.error("--counts 必须是逗号分隔的整数")
    if not args.counts or args.counts[0] <= 0:
        parser.error("--counts 必须包含正整数")
    try:
        args.ports = [int(x.strip()) for x in args.ports.split(",") if x.strip()]
    except ValueError:
        parser.error("--ports 必须是逗号分隔的端口")
    if not args.ports:
        parser.error("--ports 不能为空")
    if args.confirm_rounds < 0:
        parser.error("--confirm-rounds 不能为负数")
    if args.enrich < args.counts[-1]:
        args.enrich = args.counts[-1]
    return args


def main(argv=None):
    args = parse_args(argv)
    out_dir = Path(args.out_dir).expanduser().resolve()
    work_dir = Path(args.work_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    rng = random.Random(args.seed) if args.seed is not None else random.Random()
    families = ["v4", "v6"] if args.family == "both" else [args.family]
    cfst = ensure_cfst(args.cfst, args.cfst_version)
    colo_map = load_colo_map()

    v4_entries = []
    v6_entries = []

    if "v4" in families:
        try:
            nets = load_prefixes(4, not args.no_refresh_prefixes)
            candidates = build_v4_candidates(nets, args.v4_samples, rng)
            log("IPv4 候选数量: {}".format(len(candidates)))
            rows = run_cfst(cfst, "v4", candidates, work_dir, args)
            if args.no_colo:
                v4_entries = [
                    dict(row, colo="", country="XX") for row in rows[:args.enrich]
                ]
            else:
                v4_entries = enrich(rows, args.enrich, args.colo_workers,
                                    args.colo_timeout, colo_map,
                                    confirm_rounds=args.confirm_rounds)
        except Exception as exc:
            warn("IPv4 扫描失败: {}".format(exc))

    if "v6" in families:
        try:
            if not ipv6_egress_ok():
                raise RuntimeError("本机没有可用的 IPv6 出口，跳过 IPv6 扫描")
            # 默认使用仓库内置的 XIU2 /48 列表：GitHub raw 在国内经常超时，
            # 而这份列表本身很少变化，需要更新时用 --refresh-v6。
            nets = load_prefixes(6, args.refresh_v6)
            candidates = build_v6_candidates(nets, args.v6_samples, rng)
            log("IPv6 候选数量: {}".format(len(candidates)))
            rows = run_cfst(cfst, "v6", candidates, work_dir, args)
            if args.no_colo:
                v6_entries = [
                    dict(row, colo="", country="XX") for row in rows[:args.enrich]
                ]
            else:
                v6_entries = enrich(rows, args.enrich, args.colo_workers,
                                    args.colo_timeout, colo_map,
                                    confirm_rounds=args.confirm_rounds)
        except Exception as exc:
            warn("IPv6 扫描失败: {}".format(exc))

    if not v4_entries and not v6_entries:
        log("没有拿到任何可用结果，保留上一次的 txt 文件不动")
        return 1

    timestamp = dt.datetime.now(
        dt.timezone(dt.timedelta(hours=args.tz_offset))
    ).strftime("%Y-%m-%d %H:%M")

    write_diagnostics(work_dir, v4_entries, v6_entries)
    written = write_outputs(out_dir, args.counts, v4_entries, v6_entries,
                            args.ports, timestamp)
    if args.update_seed:
        written += write_seed(Path(args.seed_dir).expanduser().resolve(), args.counts,
                              v4_entries, v6_entries, args.ports, timestamp)

    print()
    print("扫描完成：IPv4 {} 条，IPv6 {} 条，共写入 {} 个文件".format(
        len(v4_entries), len(v6_entries), len(written)
    ))
    for family, entries in (("IPv4", v4_entries), ("IPv6", v6_entries)):
        if entries:
            top = entries[0]
            tls_ms = top.get("tls_ms")
            timing = "{:.0f}ms TLS".format(tls_ms) if tls_ms is not None else "{:.0f}ms TCP".format(top["delay"])
            print("  {} 首选: {} {} #{} {}".format(
                family, top["ip"], timing, top["country"],
                flag_emoji(top["country"])
            ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
