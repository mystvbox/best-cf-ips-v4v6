# Best CF IPs（IPv4 + IPv6，纯托管）

自动生成 Cloudflare 优选 IP，输出 edgetunnel / cfnew 兼容的纯文本订阅。GitHub Actions 每 4 小时抓取国内多线实测数据，用 Globalping 中国电信/联通/移动探针复测后自动提交，不需要自己的电脑或 VPS。

## 订阅地址

网页版订阅面板（每条地址带复制按钮，需先启用 Pages，见下方部署）：https://mystvbox.github.io/best-cf-ips-v4v6/

每个地址也是独立代码块，点右上角的复制按钮即可，然后填入 edgetunnel / cfnew 的优选 IP 来源。

**主订阅：IPv4 + IPv6 混合**

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ip-scanned-top20.txt
```

**联通用户优先：Globalping 实测合格**

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/china-cu.txt
```

**联通 + 移动双网合格：v4 + v6**

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/china-cu-cm.txt
```

**任意运营商实测合格：v4 + v6**

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/china-all.txt
```

**仅 IPv4**

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ipv4-scanned-top20.txt
```

**仅 IPv6**

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ipv6-scanned-top20.txt
```

**jsDelivr 加速（有缓存，更新可能延迟数小时）**

```text
https://cdn.jsdelivr.net/gh/mystvbox/best-cf-ips-v4v6@main/best-cf-ip-scanned-top20.txt
```

混合订阅有 `top20` / `top50` / `top100` 三档，数字越大包含越多；输出按每 4 个 IPv4 插 1 个 IPv6 排列（top20 = 16 个 v4 + 4 个 v6），优先保留本机实测更快的 v4 头部。电信、移动把 `cu` 换成 `ct`、`cm`；联通和移动双网都要就选用 `china-cu-cm.txt`（两边都实测合格的交集）。

> cfnew 只支持一个链接；要双栈就用混合文件。

## 输出文件

| 文件 | 内容 |
| --- | --- |
| `best-cf-ip-scanned-top{20,50,100}.txt` | IPv4 + IPv6 混合 |
| `best-cf-ipv4-scanned-top20.txt` | 仅 IPv4 |
| `best-cf-ipv6-scanned-top20.txt` | 仅 IPv6 |
| `china-{all,cu,ct,cm}.txt` | Globalping 中国探针实测合格，分档排序，v4 最多 50 / v6 最多 25 条 |
| `china-cu-cm.txt` | 联通和移动都实测合格的交集，适合双网用户 |

格式：IPv4 为 `IP:443#HK 🇭🇰`，IPv6 为 `[IP]:443#US 🇺🇸`。IPv6 必须带方括号。

`china-*` 宁缺毋滥：本轮没有合格 IP 时写空列表，不沿用旧数据。排序先按运营商实测落点分档（联通列表 HKG/SJC 优先、其他非 LAX 其次、LAX 最后；电信/移动列表 HKG > 亚洲/美西非 LAX > LAX > 其他），同档按 RTT > 源速度 > HTTP 总耗时 > TTFB > 波动；同一文件内 v4 在前、v6 在后，每协议最多 v4 50 / v6 25 条。

## 更新机制

1. 抓取 WeTest、4ce、HostMonit、联通 termux、BestCFip 的国内实测候选；
2. 用 Cloudflare 官方网段过滤（优先官方 JSON API，失败时回退官网文本接口和内置副本）；
3. 对 IPv4 做 TCP + TLS + HTTP 可达性复验，只淘汰死 IP；
4. 用 Globalping 中国电信/联通/移动 eyeball 探针复测候选：同一运营商至少 2 个不同探针成功、TCP RTT 中位数 ≤300ms 才算合格；记录 TCP RTT、TLS、TTFB（建连 + TLS + 首字节）、下载耗时和 HTTP 总耗时，任一运营商探针不足 2 个的候选优先补测；
5. 7 天内曾实测合格、但当前源已消失的 IP 会进入恢复池：每轮只按「合格运营商数 > 最近验证时间 > RTT」取 IPv4 前 10 / IPv6 前 5 条参与补位和输出，不再把 7 天历史全量写进订阅；超过 96 小时的历史合格证据安排复测刷新；全部本地种子按「最久未测 + 本地顺序」分批轮换验证；
6. 按「本机前 20 种子本地优先（实测不合格则让位）> 国内实测 > 线路 > colo > 延迟」排序输出；混合订阅再按每 4 个 v4 插 1 个 v6 排列（本机 `src/scan.py` 与托管扫描一致），避免走 LAX 的 v6 占掉一半头部位置；
7. 额外生成 `china-cu-cm.txt`，只收录联通和移动都实测合格的地址（交集）；`china-*` 每种协议每轮最多输出 v4 50 / v6 25 条，v4 在前、v6 在后。

`seed/` 保存了本机实测快照。每个协议前 20 个种子只要在国内探针实测合格（或还没测出失败）就保留本地顺序；优先线路要测满 2 个探针仍不合格才会让位给新鲜源或恢复池中实测合格的候选（恢复池每轮仅 v4 10 / v6 5 条，探针不足 2 个不算失败，会先补测）。这样本地网络实测结果仍是主导信号，同时头部也能被自动扫描改善。

每 4 小时自动运行一次（北京时间 01:16 / 05:16 / 09:16 / 13:16 / 17:16 / 21:16）。GitHub 定时任务高峰期会延迟几分钟到几小时，个别时段甚至可能被跳过，属正常现象；以 Actions 运行记录为准。

主扫描之外还有一个 `CF-IP Scheduled Watchdog` 工作流，每 15 分钟检查一次 `docs/updated.txt` 的最后发布时间：如果结果已超过 4 小时 15 分钟未更新、主工作流当前没有排队或运行中的任务，且最近 1 小时内没有失败记录，就通过 `workflow_dispatch` 自动补跑一轮。主工作流对定时和 Watchdog 触发带有 30 分钟防重复保护，不会重复扫描。Watchdog 只使用仓库自带的 `GITHUB_TOKEN`，不需要额外密钥。

## 部署

1. 把仓库上传到 GitHub，默认分支 `main`，建议公开（私有仓库 raw 需要 token）。
2. 打开 `Actions`，启用 workflow，运行 `Update CF IPs (hosted)`。
3. 可选：`Settings` → `Pages` → Source 选 `Deploy from a branch`，分支 `main`、目录 `/docs`，保存后即可使用网页版订阅面板。
4. 等运行完成，订阅地址即可使用。

可选：在 `Settings` → `Secrets and variables` → `Actions` 添加 `GLOBALPING_TOKEN`（[Dashboard](https://dash.globalping.io/)），提高 Globalping 额度。不添加也能跑，匿名额度 250 次/小时。

## 本地运行

```powershell
python src/hosted_scan.py --carrier auto --counts 20,50,100
```

常用参数：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--carrier` | `auto` | `auto` / `cu` / `ct` / `cm` / `all` |
| `--counts` | `20,50,100` | 输出档位 |
| `--seed-priority` | `20` | 每个协议本机种子优先保留数（实测失败时由合格候选补位） |
| `--no-validate` | 关闭 | 跳过 IPv4 可达性复验 |
| `--no-china-probe` | 关闭 | 跳过 Globalping 实测 |
| `--china-budget-v4` / `-v6` | `24` / `14` | 每轮国内探针 IP 数 |

### 本机种子扫描（可选）

```powershell
python src/scan.py --family both --counts 20,50,100,200,400 --update-seed
```

- 通过初筛的候选默认追加 1 轮 TLS/HTTP 复测（共 2 次观测，`--confirm-rounds 0` 可关闭）；TLS 耗时取中位数、波动取极差，colo 取多数票，降低单次握手抖动对种子顺序的影响。
- 混合订阅按每 4 个 v4 插 1 个 v6 输出，与托管扫描一致。
- `work/scan-result.csv` 记录 `tls_ms`、`tls_rounds`、`tls_attempts`、`tls_spread_ms` 等字段，便于复核排序。

## 常见问题

**china-* 文件只有几条或为空？**

规则严且受 Globalping 免费额度限制，每轮只测少量 IP；历史会保留 7 天并自动恢复曾合格的 IP，全部本地种子会分批轮换验证。想更快积累可配置 `GLOBALPING_TOKEN`。

**同一个 IP 在联通/电信/移动文件里国家不同？**

Cloudflare anycast 在不同运营商落到不同边缘节点，国旗标注的是实际落地。

**IPv6 结果为什么都是美国？**

运营商把 Cloudflare IPv6 路由到了洛杉矶等美国节点，标注的是落地而非注册地。

**raw 链接 404？**

仓库是私有，或 workflow 还没跑完。确认文件已在 `main` 分支。

**定时任务没按点跑？**

GitHub schedule 高峰期会延迟几分钟到几十分钟，属正常现象。

## 数据源

WeTest、4ce、HostMonit、LeilaoMi/cf-termux-pick、joname1/BestCFip、Globalping、Cloudflare 官方网段与 colo 数据。

## 参考项目（方法参考）

以下项目只用于方法借鉴，**没有**把它们的 IP 列表作为新数据源接入；定时任务、本地种子优先规则和原有数据源保持不变。

- [XIU2/CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest)：TCP/TLS/colo 分阶段探测与延迟、丢包筛选思路；低延迟不必然等于高吞吐。
- [badafans/Cloudflare-IP-SpeedTest](https://github.com/badafans/Cloudflare-IP-SpeedTest)：并发、TLS 与多阶段测速参数设计。
- [ahang39/router](https://github.com/ahang39/router)：初筛 → 多轮复测 → 详细 CSV 诊断的发布流程；本机扫描的复测中位数和诊断字段参考该流程。
- [rsmfcs/cf-IP](https://github.com/rsmfcs/cf-IP)：把延迟、速度、可靠性与波动分开评估，并以国内探针实测 colo 为准；仅方法参考。
- [SamNet-dev/cfray](https://github.com/SamNet-dev/cfray)：Clean IP Finder 的 TLS + Cloudflare 校验、渐进式测速与 TTFB 指标；本项目据此补充 Globalping 分层耗时诊断。
- [Globalping HTTP schema](https://cdn.jsdelivr.net/gh/jsdelivr/globalping@master/public/v1/components/schemas.yaml)：`tcp` / `tls` / `firstByte` / `download` / `total` 字段定义。

## 免责声明

仅用于网络质量测试与学习研究，请遵守当地法律法规及 Cloudflare 服务条款。

## License

MIT
