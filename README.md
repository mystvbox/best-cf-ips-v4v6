# Best CF IPs（IPv4 + IPv6，纯托管）

自动生成 Cloudflare 优选 IP，**同时支持 IPv4 和 IPv6**，输出可直接被 [edgetunnel](https://github.com/cmliu/edgetunnel) / [cfnew](https://github.com/byJoey/cfnew) 使用的纯文本列表。

默认模式是**纯托管**：不需要自己的电脑、VPS 或 self-hosted runner。GitHub Actions 定时抓取国内多线实测数据、过滤非 Cloudflare IP、做可达性复验，再用 **Globalping 中国大陆电信/联通/移动探针**复测头部候选，最后自动提交结果。`seed/` 里保存了一份本机实测快照，用来把“你家宽带的效果”固定放在榜单头部。

> 如果你要的是“每次都在我家宽带上重新测”，可以手动跑一次本机扫描刷新 `seed/`。两种模式共用同一套输出格式。

## 输出示例

`best-cf-ip-scanned-top20.txt`（IPv4 + IPv6 混合）：

```text
# 20 best cf ips scanned at 2026-11-26 19:38
104.17.142.144:443#US 🇺🇸
[2606:4700:3007:f415:25d7:a45b:37be:b4e7]:443#US 🇺🇸
104.21.43.101:443#HK 🇭🇰
[2606:4700:3019:85a0:7cb2:230e:c577:370c]:443#US 🇺🇸
```

- IPv4：`IP:端口#国家代码 国旗`
- IPv6：`[IP]:端口#国家代码 国旗`（**必须带方括号**，edgetunnel 才能正确解析）
- 第一行 `#` 开头的是注释，客户端会忽略

每次运行会生成：

| 文件 | 内容 |
| --- | --- |
| `best-cf-ip-scanned-top{20,50,100,200,400}.txt` | IPv4 + IPv6 混合 |
| `best-cf-ipv4-scanned-top{...}.txt` | 仅 IPv4 |
| `best-cf-ipv6-scanned-top{...}.txt` | 仅 IPv6 |
| `best-cf-ip-cu-scanned-top{...}.txt` | 联通线路源（`auto`/`cu` 时含本机种子，混合 v4/v6） |
| `best-cf-ip-ct-scanned-top{...}.txt` | 电信线路源（`--carrier ct` 时含本机种子） |
| `best-cf-ip-cm-scanned-top{...}.txt` | 移动线路源（`--carrier cm` 时含本机种子） |
| `best-cf-ip-verified-all.txt` | **只含 Globalping 中国探针验证合格的 IP**（任意运营商，v4+v6） |
| `best-cf-ip-verified-{cu,ct,cm,cu-cm}.txt` | 分运营商验证合格列表（`cu-cm` 要求联通和移动都合格） |
| `china-{cu,ct,cm,cu-cm}.txt` | 上面四个文件的社区习惯别名，内容相同 |
| `china-all.txt` | `best-cf-ip-verified-all.txt` 的别名 |
| `all.txt` | 所有可用候选 |
| `fast.txt` | 源测速 ≥ 5 Mbps 且未被 runner 淘汰 |
| `stable.txt` | 丢包为 0、速度 ≥ 1 Mbps 且未被 runner 淘汰 |

> 分线路文件只包含该线路源实测到的 IP。电信/移动公开源每轮通常只有十几条，所以 `ct`/`cm` 的高档位文件会与 `top20` 内容相同，这是数据量上限，不是截断错误。
>
> `verified` / `china-*` 文件按“中国探针实测合格”筛选，宁缺毋滥；本轮没有合格 IP 时会写成只有注释头的空列表，不沿用旧数据。想要更多结果，可以调大 `CHINA_PROBE_BUDGET` 或等下一轮历史累积。

诊断文件（`output/summary.json`、`output/candidates.csv`、`output/china-probe.json`）只上传到 Actions artifact，不提交到仓库；国内实测历史保存在 `state/china-history-v{4,6}.json`，会随仓库提交，用于 7 天内复用证据。

## 两种模式

| 模式 | 是否需要自己的机器 | 测量视角 | 适合 |
| --- | --- | --- | --- |
| **纯托管**（默认，`scan-hosted.yml`） | 不需要 | 国内公开多线源 + 本机种子快照 | 想全自动、长期不用管 |
| **本机刷新**（可选，`scan.yml` 或本机命令） | 需要国内 Windows 电脑 / VPS | 你家宽带实时测量 | 想更新“本机效果” |

### 纯托管为什么能保留“本机效果”

GitHub 官方 runner 在境外，也没有 IPv6 出口，直接在上面扫出来的延迟对国内宽带没有意义。所以本项目不这么做，而是：

1. **本机种子优先**：`seed/local-v4.txt`、`seed/local-v6.txt` 是上一次在本机扫描的结果。每个协议的前 20 个会直接占据榜单头部，这部分就是你家宽带的真实结果；国内探针只会在种子内部微调顺序，不会让非种子插队。
2. **国内源补充新鲜候选**：WeTest、4ce、HostMonit、联通 termux 源都在国内线路实测，带延迟/速度/线路，部分还带真实 colo（HKG/SIN/LAX）。
3. **runner 只做可达性复验**：对 IPv4 做 TCP 443 + TLS + `/cdn-cgi/trace`，只淘汰死 IP，不用 runner 的延迟排序。
4. **Globalping 中国探针复测**：每轮挑 20 个本机种子 + 新鲜国内源，分别用中国大陆电信、联通、移动的 eyeball 探针访问 `https://www.cloudflare.com/cdn-cgi/trace`。同一运营商至少 2 个不同探针成功、TCP RTT 中位数 ≤ 300ms 才算合格，并记录该运营商实际落地的 colo。
5. **IPv6 用国内源实测数据**：runner 没有 IPv6 时不做二次复验；Globalping 探针本身支持 IPv6，本机运行时如果检测到 IPv6 出口，也会自动复验。

所以：

- **top20 仍然只由本机种子组成**；如果国内探针发现某个种子在优先线路上 RTT >300ms 或 HTTP 不通，会在种子内部降权，但不会让非种子插队；
- **top50 以后会混入国内源的新候选**，保持更新；
- **`verified` / `china-*` 是“国内探针亲测”**，比公开源的二手延迟更可信，但每轮受 Globalping 额度限制，数量不会很多；
- 想让 top20 也更新，在本机跑一次 `python src/scan.py --update-seed`（或手动运行 `Refresh local seed` workflow）即可。

`seed/` 内部不是简单按 TCPing 排：CFST 先筛出候选，colo 探测时顺带记录 TLS 握手 + HTTP 首包耗时，再给亚洲 colo 加偏好（HKG/SIN 等 0ms、美西 +80ms）。所以 v4 头部通常是 HK；v6 取决于运营商路由，当前这条线全落 LAX。

## 工作原理

```text
本机 seed（v4/v6）──────────────┐
WeTest 国内多线（v4/v6, colo）──┤
4ce 国内多线（v4/v6）───────────┤
HostMonit（v4）─────────────────┼─→ 合并去重 ─→ CF 官方网段过滤 ─→ IPv4 可达性复验
联通 termux（v4/v6, colo）──────┤                                      │
BestCFip 聚合（兜底）───────────┘                                      ↓
                                                          Globalping 中国探针（v4/v6）
                                                                       │
                                                                       ↓
                                                         按 种子/国内实测/线路/colo/延迟 排序
                                                                      │
                                                                      ↓
                                                  输出 topN + verified/china-* + 分线路 + all/fast/stable
```

排序优先级：

1. 本机 seed 前 20 个（每个协议）；
2. 国内实测：优先线路合格 > 未测 > 其他线路合格（优先线路未测）> 优先线路实测不合格；
3. 优先线路（`auto` 默认联通 `CU`，因为实测你的线路与联通源最吻合）；
4. 亚洲 colo（HKG/SIN/NRT/KIX/ICN/TPE…）> 美西（LAX/SJC/SEA…）> 其他 > 未知；
5. 来源优先级：seed > WeTest > termux > 4ce > HostMonit > BestCFip；
6. 源延迟、源速度。

## 数据源

| 来源 | 协议 | 线路 | 说明 |
| --- | --- | --- | --- |
| `seed/` | v4 + v6 | 本机 | 本机扫描快照，榜单头部优先 |
| [WeTest](https://www.wetest.vip/page/cloudflare/address_v4.html) | v4 + v6 | 电信/联通/移动 | 服务端渲染表格，带 colo、延迟、速度 |
| [4ce](https://api.4ce.cn/api/bestCFIP) | v4 + v6 | 电信/联通/移动 | 约 15 分钟更新，带延迟/速度/丢包，无 colo |
| [HostMonit](https://api.hostmonit.com/get_optimization_ip) | v4 | 电信/联通/移动 | 国内节点；其 IPv6 是欧洲 NETCUP 测的，已自动丢弃 |
| [LeilaoMi/cf-termux-pick](https://github.com/LeilaoMi/cf-termux-pick) | v4 + v6 | 联通 | 带 colo，量少但质量稳定 |
| [joname1/BestCFip](https://github.com/joname1/BestCFip) | v4 | 聚合 | 兜底用，无延迟数据；v6 备注没有国家/colo，已不采用 |
| [Globalping](https://globalping.io/) | v4 + v6 | 电信/联通/移动 | 中国大陆 eyeball 探针实时 HTTPS 测量，记录 TCP RTT 和实际落地 colo |

所有候选都会用 Cloudflare 官方网段（`src/data/cf_ips_v4.txt`、`cf_ips_v6.txt`）过滤，反代 IP、非 CF IP 不会进入输出。

## 部署（纯托管，5 分钟）

### 1. 上传到 GitHub

把本项目上传到一个 GitHub 仓库，默认分支保持 `main`。

- **公开仓库**：raw 订阅链接可直接访问，推荐。
- **私有仓库**：raw 链接需要 token，edgetunnel/cfnew 里不方便用；建议公开。
- 仓库里的 workflow 只有 `schedule` 和 `workflow_dispatch`，没有 `pull_request`，不会执行他人提交的代码。

### 2. 启用 Actions

打开仓库 `Actions` 页面，如果提示 workflow 未启用，点启用。然后：

`Actions` → `Update CF IPs (hosted)` → `Run workflow`

第一次运行会抓取国内源、复验 IPv4、调用 Globalping 中国探针、生成文件并自动提交。之后每 6 小时（北京时间 04:30 / 10:30 / 16:30 / 22:30）自动运行。

**可选：提高 Globalping 额度。** 在 `Settings` → `Secrets and variables` → `Actions` → `New repository secret` 添加 `GLOBALPING_TOKEN`（在 [Globalping Dashboard](https://dash.globalping.io/) 创建）。不添加也能运行：匿名额度是 250 次/小时，默认每轮 24 个 IPv4 + 8 个 IPv6，够用；添加 token 后额度更高，可以调大预算。

### 3. 配置订阅

把 raw 链接填入对应项目的优选配置：

- **edgetunnel**：填到「自定义优选 / 自定义订阅汇聚」框，支持多个链接（一行一个）；
- **cfnew**：填到「优选 IP 来源 URL」框，只支持单个链接。

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ip-scanned-top20.txt
```

可选档位：`top20` / `top50` / `top100` / `top200` / `top400`。每个档位都包含前一个档位的内容，选一个即可。

只要 IPv4 或只要 IPv6：

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ipv4-scanned-top20.txt
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ipv6-scanned-top20.txt
```

按线路选（联通/电信/移动）：

```text
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ip-cu-scanned-top20.txt
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ip-ct-scanned-top20.txt
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ip-cm-scanned-top20.txt
```

按国内探针实测选（更严格，数量少但更可信）：

```text
# 联通用户优先用这个
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/china-cu.txt

# 电信 / 移动
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/china-ct.txt
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/china-cm.txt

# 任意运营商合格，v4+v6 混合；标签取“最快合格运营商”的落地
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/best-cf-ip-verified-all.txt
https://raw.githubusercontent.com/mystvbox/best-cf-ips-v4v6/main/china-all.txt
```

> 同一个 IP 在联通/电信/移动的落地可能不同，所以分运营商文件的国旗会不一样。联通宽带只要 IPv4 严格合格时用 `china-cu.txt`；想要双栈、且能接受“任意一条线路合格”时用 `best-cf-ip-verified-all.txt`（或等价的 `china-all.txt`）。如果 `china-cu.txt` 暂时没有 IPv6，可以继续用 `best-cf-ipv6-scanned-top20.txt` 作为 v6 补充。

jsDelivr 加速（有缓存，更新可能延迟数小时）：

```text
https://cdn.jsdelivr.net/gh/mystvbox/best-cf-ips-v4v6@main/best-cf-ip-scanned-top20.txt
```

> cfnew 只能填一个链接；想同时用 v4 和 v6 时选混合文件，或分两次切换。

## 可选：刷新“本机效果”

### 方式 A：本机直接跑（推荐，最简单）

需要 Python 3.9+。在项目目录执行：

```powershell
# 完整扫描：全部 IPv4 /24 + 1500 个 IPv6 地址，约 2~5 分钟
python src/scan.py --family both --v4-samples 0 --v6-samples 1500 `
    --counts 20,50,100,200,400 --enrich 500 --update-seed
```

扫描器会先 CFST TCPing 筛候选，再在 colo 探测时记录 TLS 耗时，并按「TLS + colo 偏好」排序——这比只看 TCPing 更接近 edgetunnel 的实际体验。

`--update-seed` 会把本次结果写入 `seed/local-v4.txt` 和 `seed/local-v6.txt`。然后提交：

```powershell
git add best-cf-ip*-scanned-top*.txt seed/
git commit -m "chore: refresh local seed"
git push
```

也可以直接用脚本：

```powershell
.\scripts\run-scan.ps1 -Mode full -Commit
```

### 方式 B：self-hosted runner

如果想让 GitHub 定时/手动帮你跑本机扫描：

1. 仓库 `Settings` → `Actions` → `Runners` → `New self-hosted runner` → Windows / x64；
2. 复制 token，在本机 PowerShell 执行：

```powershell
.\scripts\setup-self-hosted-runner.ps1 -Repo "mystvbox/best-cf-ips-v4v6" -Token "粘贴token"

# 或安装为 Windows 服务（管理员 PowerShell）
.\scripts\setup-self-hosted-runner.ps1 -Repo "mystvbox/best-cf-ips-v4v6" -Token "粘贴token" -InstallService
```

3. 到 `Actions` → `Refresh local seed (self-hosted, optional)` → `Run workflow`。

这个 workflow 只手动触发，不会定时排队；没装 runner 时不用管它，纯托管模式不受影响。

## 本机手动运行

```powershell
# 快速验证（约 1 分钟，输出 top20/50/100，不更新 seed）
.\scripts\run-scan.ps1 -Mode quick

# 正式扫描（约 2~5 分钟，输出 top20~400，并刷新 seed）
.\scripts\run-scan.ps1 -Mode full

# 扫描并自动提交推送
.\scripts\run-scan.ps1 -Mode full -Commit
```

直接调用 Python 也可以：

```powershell
# 本机真实扫描
python src/scan.py --family both --v4-samples 0 --v6-samples 1500 `
    --counts 20,50,100,200,400 --enrich 500 --update-seed

# 纯托管模式（本机也能跑，便于调试）
python src/hosted_scan.py --carrier auto --counts 20,50,100,200,400
```

## 参数说明

### `src/hosted_scan.py`（纯托管）

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--carrier` | `auto` | `auto` / `cu` / `ct` / `cm` / `all`；`auto` 默认联通优先 |
| `--counts` | `20,50,100,200,400` | 输出档位 |
| `--seed-priority` | `20` | 每个协议保留多少个本机 seed 结果在头部 |
| `--no-seed` | 关闭 | 不使用 `seed/`，完全按国内源排序 |
| `--no-validate` | 关闭 | 跳过 runner 的 IPv4 可达性复验 |
| `--max-candidates` | `800` | 参与 IPv4 复验的最大候选数 |
| `--no-china-probe` | 关闭 | 跳过 Globalping 中国运营商实测 |
| `--china-budget-v4` | `24`（`CHINA_PROBE_BUDGET`） | 每轮 IPv4 国内探针 IP 数 |
| `--china-budget-v6` | `8`（`CHINA_IPV6_PROBE_BUDGET`） | 每轮 IPv6 国内探针 IP 数 |
| `--china-pool-v4` | `150` | 参与国内实测的 IPv4 候选池（前 20 个种子必留） |
| `--china-pool-v6` | `80` | 参与国内实测的 IPv6 候选池 |
| `--workers` | `40` | 复验并发 |
| `--timeout` | `4.0` | 单次复验超时（秒） |
| `--rounds` | `2` | 每个 IP 复验轮数 |
| `--out-dir` | 仓库根目录 | 输出目录 |
| `--seed-dir` | `seed/` | 种子目录 |

### `src/scan.py`（本机真实扫描）

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--family` | `both` | `both` / `v4` / `v6` |
| `--v4-samples` | `0` | IPv4 候选 `/24` 数量，`0` 表示全部（约 5955 个） |
| `--v6-samples` | `1500` | IPv6 随机地址数量 |
| `--counts` | `20,50,100,200,400` | 输出档位 |
| `--ports` | `443` | 输出端口，多个用逗号分隔并轮换（如 `443,2053,2083,2096,8443`） |
| `--enrich` | `500` | 识别 colo 并测 TLS 的 IP 数量，自动不低于最大档位 |
| `--threads` | `200` | CFST 测速线程数 |
| `--ping-times` | `4` | 每个 IP 的探测次数 |
| `--scan-port` | `443` | 测速端口 |
| `--colo-workers` | `24` | colo 识别并发数 |
| `--colo-timeout` | `3.0` | 单次 colo 请求超时（秒） |
| `--no-colo` | 关闭 | 跳过 colo 识别，国家统一输出 `XX` |
| `--no-refresh-prefixes` | 关闭 | 不联网刷新 IPv4 段，直接用内置列表 |
| `--refresh-v6` | 关闭 | 联网刷新 IPv6 段列表（默认用内置副本，避免 GitHub raw 超时） |
| `--update-seed` | 关闭 | 把本次结果写入 `seed/` |
| `--seed-dir` | `seed/` | 种子目录 |
| `--cfst` | 自动查找 | 手动指定 `cfst.exe` 路径 |
| `--out-dir` | 仓库根目录 | 输出目录 |
| `--work-dir` | `work/` | 临时文件与诊断 CSV 目录 |

## 目录结构

```text
.
├─ .github/workflows/
│  ├─ scan-hosted.yml       # 纯托管定时任务（默认）
│  └─ scan.yml              # 可选：本机 self-hosted 刷新 seed
├─ scripts/
│  ├─ setup-self-hosted-runner.ps1
│  ├─ run-scan.ps1
│  └─ validate_outputs.py   # 输出格式/数量/网段校验
├─ seed/
│  ├─ local-v4.txt          # 本机 IPv4 实测种子
│  └─ local-v6.txt          # 本机 IPv6 实测种子
├─ src/
│  ├─ hosted_scan.py        # 纯托管聚合器
│  ├─ china_probe.py        # Globalping 中国运营商实测
│  ├─ scan.py               # 本机 CFST 扫描器
│  └─ data/
│     ├─ cf_ips_v4.txt
│     ├─ cf_ips_v6.txt
│     ├─ cf_ipv6_prefixes.txt
│     └─ cloudflare-colos.json
├─ state/
│  ├─ china-history-v4.json # 国内实测历史（7 天有效，需提交）
│  └─ china-history-v6.json
├─ best-cf-ip*-scanned-top*.txt
├─ best-cf-ip-verified-*.txt
├─ china-{cu,ct,cm,cu-cm}.txt
├─ all.txt / fast.txt / stable.txt
├─ output/                  # 诊断 CSV/JSON（不提交，上传 artifact）
└─ work/                    # 临时文件（不提交）
```

## 常见问题

**纯托管的结果真的等于我家宽带吗？**

不完全等于。榜单头部（每个协议前 20 个）来自 `seed/`，是你上次本机实测的快照；后面的候选来自国内多线公开源，再由 runner 做可达性复验。`verified` / `china-*` 文件额外用 Globalping 的中国电信/联通/移动探针实时复测，能反映分运营商的真实落地和 RTT。想要完全实时，就在本机跑一次 `--update-seed`。

**`verified` / `china-*` 和 `scanned` 有什么区别？**

`scanned` 是“本机种子 + 国内公开源 + runner 可达性复验”，数量多，适合直接当订阅；`verified` / `china-*` 只保留 Globalping 中国探针亲测合格的 IP，数量少，但延迟和落地更可信。两者可以同时用，也可以只用其中一个。

**为什么 verified 文件只有几条，甚至为空？**

因为规则很严：同一运营商至少 2 个不同探针成功、TCP RTT 中位数 ≤ 300ms、HTTP 必须拿到 Cloudflare trace（200）。Globalping 匿名额度是 250 次/小时，默认每轮只测 24 个 IPv4 + 8 个 IPv6；首次运行没有历史，只能出少量结果，之后每 6 小时逐步累积。返回 403/1034 的 IP 不会进 verified（该边缘 IP 对测试 zone 受限），但仍可能留在 `scanned` 主列表。想更快积累：配置 `GLOBALPING_TOKEN`，调大 `CHINA_PROBE_BUDGET` / `CHINA_IPV6_PROBE_BUDGET`，或本机运行 `python src/hosted_scan.py --china-budget-v4 60 --china-budget-v6 20`。

**为什么同一个 IP 在联通/电信/移动文件里国家不同？**

Cloudflare 是 anycast，同一个 IP 在不同运营商路由下会落到不同边缘节点。`verified` 文件按该运营商探针实际看到的 colo 标注，例如同一个 HK IP 可能联通落 HKG、电信落 AMS、移动落 LHR。这不是标注错误，而是分运营商线路差异。

**`state/` 可以删吗？**

不要删。`state/china-history-v{4,6}.json` 保存 7 天内的国内实测证据；删掉会重新消耗 Globalping 额度，`verified` 文件也会暂时变少。

**Globalping 额度用完了会怎样？**

脚本会先读 `/limits` 自动收缩本轮预算；遇到 429 就停止本轮探测，主流程继续，并用 7 天内的历史结果回填。不会让整个 workflow 失败。

**为什么 top20 和上次本机扫描一样？**

因为 `seed-priority` 默认是 20。把 `--seed-priority 0` 或 `--no-seed` 可以完全按国内源排序；但那样 top20 就不再是你家宽带的结果。

**为什么 IPv6 结果全是美国？**

你的运营商把 Cloudflare IPv6 的 anycast 路由到了洛杉矶（LAX）等美国节点。国旗标注的是**实际落地的边缘节点**，不是 IP 注册地。这是线路调度结果，不是 bug。

**为什么 IPv6 没有做 runner 复验？**

GitHub 官方 runner 没有 IPv6 出口。本项目直接用国内源的 IPv6 实测数据，并用 Globalping 中国探针复测；如果你在本机运行，检测到 IPv6 出口后会自动复验。

**WeTest / 4ce / HostMonit 某个源失败了怎么办？**

脚本会重试并跳过失败源，其余源继续生成结果。Actions 日志里会打印 `WARNING`，`output/summary.json` 里也有失败源信息。某个源临时挂掉不会让整个任务失败。

**输出文件数量不对 / 格式不对？**

workflow 在提交前会运行 `python scripts/validate_outputs.py`，检查：

- UTF-8 无 BOM、LF 换行；
- 头部数量与实际行数一致；
- 每行都能被 edgetunnel 的正则解析；
- IPv6 带方括号；
- 文件里没有混入另一协议；
- IP 属于 Cloudflare 官方网段；
- 同一文件无重复 IP。

本地也可以随时运行这个脚本检查。

**raw 链接 404？**

仓库是私有，或者文件还没生成。私有仓库的 raw 需要 token，建议把仓库设为公开；生成后确认 `best-cf-ip-scanned-top20.txt` 已在 `main` 分支。

**Actions 定时任务没按点跑？**

GitHub 的 `schedule` 在高峰期可能延迟几分钟到几十分钟；公开仓库连续 60 天无活动会被暂停定时任务，但本项目每 6 小时自动提交，通常不会触发。

**self-hosted 任务一直排队？**

`Refresh local seed` 是可选 workflow，只有装了带 `cfscan` 标签的 runner 才会执行。没装就不用管它，纯托管任务不受影响。

**`#` 后面的国旗乱码？**

文件是 UTF-8 编码，客户端需要按 UTF-8 解析。Windows 记事本旧版本可能显示异常，用 VS Code 或浏览器打开确认即可。

**IPv6 地址为什么要加方括号？**

`[2606:4700::1]:443` 才能和「冒号分隔端口」区分开。edgetunnel 的纯文本解析器对不带方括号的 IPv6 会解析失败，本项目已统一加方括号。

## 数据来源与致谢

- [XIU2/CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest)：本机扫描的测速核心（GPL-3.0），运行时下载官方 release，不提交二进制；`src/data/cf_ipv6_prefixes.txt` 来自其 `ipv6.txt`。
- [Cloudflare 官方 IP 段](https://www.cloudflare.com/ips/)：候选过滤依据。
- [Cloudflare 官方 colo 数据](https://cloudflare.com/data/cloudflare-colos.json)：IATA 机场码 → 国家代码映射。
- [WeTest](https://www.wetest.vip/page/cloudflare/address_v4.html)、[4ce](https://api.4ce.cn/api/bestCFIP)、[HostMonit](https://api.hostmonit.com/get_optimization_ip)、[LeilaoMi/cf-termux-pick](https://github.com/LeilaoMi/cf-termux-pick)、[joname1/BestCFip](https://github.com/joname1/BestCFip)：国内多线实测/聚合数据。
- [LancelotRar/best-cf-ips](https://github.com/LancelotRar/best-cf-ips)：输出格式参考。

## 免责声明

本项目仅用于网络质量测试与学习研究。请遵守当地法律法规及 Cloudflare 服务条款，不要用于任何违法用途。第三方数据源的可用性、准确性和稳定性由对应项目负责；扫描产生的流量很小，但请自行承担使用风险。

## License

MIT（`src/data/cf_ipv6_prefixes.txt` 来自 GPL-3.0 项目，仅作为数据列表使用并保留出处）。
