"""校验输出文件是否满足 edgetunnel / cfnew 的解析要求。

检查项：
  - UTF-8 无 BOM、LF 换行；
  - 第一行注释里的数量与实际行数一致；
  - 每行都匹配 IP[:port]#remark，IPv6 必须带方括号；
  - 文件名里的 topN 不被超过；
  - IPv4 / IPv6 文件不混入另一协议；
  - IP 必须属于 Cloudflare 官方网段；
  - 同一文件内没有重复 IP。

用法：
    python scripts/validate_outputs.py
    python scripts/validate_outputs.py --dir work/hosted-test
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER_RE = re.compile(
    r"^#\s+(\d+)\s+best cf (?:ipv[46] )?ips (?:scanned at|verified on China .+? at)\s+",
    re.I,
)
LINE_RE = re.compile(r"^(\[[\da-fA-F:]+\]|[\d.]+):(\d{1,5})#(.+)$")
TIER_RE = re.compile(r"-top(\d+)\.txt$")


def load_nets(path: Path):
    nets = []
    if not path.exists():
        return nets
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            continue
    return nets


def is_cf(addr, nets) -> bool:
    return any(addr in net for net in nets if net.version == addr.version)


def check_file(path: Path, v4_nets, v6_nets):
    errors = []
    warnings = []
    allow_empty = "verified" in path.name or path.name.startswith("china-")
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append("文件带 UTF-8 BOM")
    if b"\r\n" in raw:
        errors.append("文件使用 CRLF 换行")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return ["不是合法 UTF-8: {}".format(exc)], []

    lines = text.splitlines()
    if not lines:
        if allow_empty:
            return errors, warnings
        return ["空文件"], warnings
    match = HEADER_RE.match(lines[0])
    if not match:
        return ["第一行不是预期的注释头: {!r}".format(lines[0][:100])], warnings
    declared = int(match.group(1))
    body = [line for line in lines[1:] if line.strip()]
    if declared != len(body):
        errors.append("头部声明 {} 条，实际 {} 条".format(declared, len(body)))
    if not body and not allow_empty:
        errors.append("没有 IP 行")

    tier = TIER_RE.search(path.name)
    if tier and len(body) > int(tier.group(1)):
        errors.append("超过文件名档位 top{}：实际 {} 条".format(tier.group(1), len(body)))

    expect_family = None
    if "ipv4" in path.name or path.name == "local-v4.txt":
        expect_family = 4
    elif "ipv6" in path.name or path.name == "local-v6.txt":
        expect_family = 6

    seen = set()
    families = set()
    for number, line in enumerate(body, start=2):
        parsed = LINE_RE.match(line)
        if not parsed:
            errors.append("第 {} 行格式不合法: {!r}".format(number, line[:120]))
            continue
        host, port_text, remark = parsed.groups()
        try:
            addr = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            errors.append("第 {} 行 IP 不合法: {!r}".format(number, host))
            continue
        port = int(port_text)
        if not 1 <= port <= 65535:
            errors.append("第 {} 行端口不合法: {}".format(number, port))
        if not remark.strip():
            errors.append("第 {} 行备注为空".format(number))
        if expect_family and addr.version != expect_family:
            errors.append("第 {} 行是 IPv{}，但文件是 IPv{}".format(number, addr.version, expect_family))
        families.add(addr.version)
        nets = v4_nets if addr.version == 4 else v6_nets
        if nets and not is_cf(addr, nets):
            errors.append("第 {} 行不在 Cloudflare 官方网段: {}".format(number, host))
        if addr in seen:
            errors.append("第 {} 行 IP 重复: {}".format(number, host))
        seen.add(addr)

    if expect_family and families and families != {expect_family}:
        errors.append("文件混入了其他协议: {}".format(sorted(families)))
    return errors, warnings


def main(argv=None):
    parser = argparse.ArgumentParser(description="校验 Cloudflare 优选 IP 输出")
    parser.add_argument("--dir", default=str(ROOT), help="输出目录")
    parser.add_argument("--skip-cf-range", action="store_true", help="跳过 Cloudflare 网段检查")
    args = parser.parse_args(argv)

    out_dir = Path(args.dir).expanduser().resolve()
    if not out_dir.is_dir():
        print("目录不存在: {}".format(out_dir), file=sys.stderr)
        return 2

    v4_nets = [] if args.skip_cf_range else load_nets(ROOT / "src" / "data" / "cf_ips_v4.txt")
    v6_nets = [] if args.skip_cf_range else load_nets(ROOT / "src" / "data" / "cf_ips_v6.txt")
    if not args.skip_cf_range and (not v4_nets or not v6_nets):
        print("警告: Cloudflare 网段文件缺失，跳过网段检查", file=sys.stderr)
        v4_nets = v6_nets = []

    files = sorted(
        set(out_dir.glob("best-cf-ip*-scanned-top*.txt"))
        | set(out_dir.glob("best-cf-ip-verified-*.txt"))
        | set(out_dir.glob("china-*.txt"))
        | {out_dir / name for name in ("all.txt", "fast.txt", "stable.txt")}
        | {out_dir / "seed" / name for name in ("local-v4.txt", "local-v6.txt")}
    )
    files = [path for path in files if path.exists()]
    if not files:
        print("没有找到输出文件: {}".format(out_dir), file=sys.stderr)
        return 2

    required = [
        out_dir / "best-cf-ipv4-scanned-top20.txt",
        out_dir / "best-cf-ipv6-scanned-top20.txt",
        out_dir / "best-cf-ip-scanned-top20.txt",
    ]
    failed = 0
    print("{:<48} {:>6}  {}".format("file", "lines", "families"))
    for path in files:
        errors, warnings = check_file(path, v4_nets, v6_nets)
        families = set()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            parsed = LINE_RE.match(line)
            if parsed:
                try:
                    families.add(ipaddress.ip_address(parsed.group(1).strip("[]")).version)
                except ValueError:
                    pass
        label = "+".join("v{}".format(v) for v in sorted(families)) or "-"
        count = max(0, len(path.read_text(encoding="utf-8", errors="replace").splitlines()) - 1)
        print("{:<48} {:>6}  {}".format(path.name, count, label))
        for warning in warnings:
            print("  WARN  {}".format(warning))
        for error in errors:
            print("  ERROR {}".format(error))
        if errors:
            failed += 1

    for path in required:
        if not path.exists():
            print("  ERROR 缺少必需文件: {}".format(path.name))
            failed += 1

    print()
    if failed:
        print("校验失败: {} 个文件有问题".format(failed), file=sys.stderr)
        return 1
    print("校验通过: {} 个文件".format(len(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
