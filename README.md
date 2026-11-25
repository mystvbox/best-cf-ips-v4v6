# Best CF IPs（IPv4 + IPv6）

自动扫描 Cloudflare 优选 IP，**同时支持 IPv4 和 IPv6**，输出可直接被 [edgetunnel](https://github.com/cmliu/edgetunnel) / [cfnew](https://github.com/byJoey/cfnew) 使用的纯文本列表。

本项目参考了 [LancelotRar/best-cf-ips](https://github.com/LancelotRar/best-cf-ips) 的输出格式，但扫描逻辑完全重写，并补上了上游没有的 IPv6 支持、真实落地国家标注和开箱即用的自动化部署。

## 输出示例

`best-cf-ip-scanned-top20.txt`（IPv4 + IPv6 混合，按延迟排序）：

```text
# 20 best cf ips scanned at 2026-11-25 22:10
104.18.34.38:443#SG 🇸🇬
172.64.159.6:443#HK 🇭🇰
[2606:4700:10:a41f:80f4:fc92:ad68:c2ef]:443#US 🇺🇸
```

- IPv4：`IP:端口#国家代码 国旗`
- IPv6：`[IP]:端口#国家代码 国旗`（**必须带方括号**，edgetunnel 才能正确解析）
- 第一行 `#` 开头的是注释，客户端会忽略

每次扫描会生成 3 组文件，每组 5 个档位：

| 文件 | 内容 |
| --- | --- |
| `best-cf-ip-scanned-top{20,50,100,200,400}.txt` | IPv4 + IPv6 混合排名 |
| `best-cf-ipv4-scanned-top{...}.txt` | 仅 IPv4 |
| `best-cf-ipv6-scanned-top{...}.txt` | 仅 IPv6 |

## 特性

- **IPv4 + IPv6 双栈**：IPv6 使用 XIU2 实测可用的 `/48` 段，避免在官方 `/32` 里随机到大量不可达地址
- **按真实落地节点标注国旗**：请求 `/cdn-cgi/trace` 读取 Cloudflare 边缘 colo（如 `HKG`、`SIN`、`LAX`），再用 Cloudflare 官方 colo 数据映射国家，**不是**按 IP 地理库猜
- **只测延迟，不跑下载测速**：使用 CloudflareSpeedTest 的 TCPing 模式（`-dd`），几万个候选也能在几分钟内扫完
- **GitHub Actions 全自动**：每 6 小时扫描并自动提交，仓库本身就是订阅源
- **纯 Python 标准库**：不需要 pip 安装任何依赖

## 目录结构

```text
.
├─ .github/workflows/
│  ├─ scan.yml              # 正式扫描（self-hosted runner，v4+v6，自动提交）
│  └─ scan-hosted.yml       # 官方 runner 预览（仅 v4，只上传 artifact）
├─ scripts/
│  ├─ setup-self-hosted-runner.ps1   # 一键安装/注册 runner
│  └─ run-scan.ps1                   # 本机手动扫描
├─ src/
│  ├─ scan.py               # 扫描主程序（候选生成/CFST/colo/输出）
│  └─ data/
│     ├─ cf_ips_v4.txt      # Cloudflare 官方 IPv4 段
│     ├─ cf_ipv6_prefixes.txt # XIU2 实测可用 IPv6 /48 段
│     └─ cloudflare-colos.json # colo(IATA) -> 国家代码
├─ best-cf-ip*-scanned-top*.txt  # 扫描结果
└─ work/                    # 临时文件与诊断 CSV（不提交）
```

## 为什么必须用 self-hosted runner

这是本项目最重要的一点：

1. **GitHub 官方托管 runner 没有 IPv6 出口**（[actions/runner-images#668](https://github.com/actions/runner-images/issues/668)），无法扫描 IPv6。
2. 官方 runner 位于国外，从那里测出来的延迟和 colo 反映的是 runner 的线路，**对国内宽带没有参考价值**。

所以正式扫描需要一台在国内、有 IPv6 的 Windows 机器（就是你自己的电脑）。GitHub 仍然负责定时触发和保存结果，只是把「执行扫描」这一步放到你的机器上，这就是 self-hosted runner。

> 仓库里的 `scan-hosted.yml` 只用于验证代码能否在官方 runner 上跑通，结果只上传 artifact，不会提交，也不代表国内优选结果。

## 部署步骤

### 1. 创建仓库

本机如果还没有 Git，先安装 [Git for Windows](https://git-scm.com/download/win)（安装时建议选择 “Install for all users”，后面装 runner 服务会用到）。也可以直接用 GitHub 网页的 “Upload files” 上传整个项目。

把本项目上传到 GitHub（新建仓库后 `git init` / `git push` 即可），默认分支保持 `main`。

> 定时任务只认默认分支上的 workflow 文件，所以请确保 `.github/workflows/scan.yml` 在 `main` 分支。

仓库公开或私有都可以：

- **公开仓库**：订阅最方便，raw 链接可直接访问。本项目 workflow 只有 `schedule` 和 `workflow_dispatch` 触发，没有 `pull_request`，因此不会执行他人提交的代码。
- **私有仓库**：更安全，但 raw 订阅链接需要带 token；如果介意，建议公开仓库 + 不添加任何 PR 触发的工作流。

### 2. 创建 self-hosted runner

打开仓库页面：

`Settings` → `Actions` → `Runners` → `New self-hosted runner` → 选择 `Windows` / `x64`

复制页面上显示的 **token**（形如 `AABBCCDD...`，约 1 小时有效，只能使用一次）。

### 3. 在本机安装 runner

在本项目目录打开 PowerShell：

```powershell
# 只在前台运行（先测试，关闭窗口即停止）
.\scripts\setup-self-hosted-runner.ps1 -Repo "你的用户名/best-cf-ips-v4v6" -Token "粘贴token"

# 或者安装为 Windows 服务（开机自启，需要管理员 PowerShell）
.\scripts\setup-self-hosted-runner.ps1 -Repo "你的用户名/best-cf-ips-v4v6" -Token "粘贴token" -InstallService
```

脚本会自动检查 Git、下载最新版 actions runner、注册并打上 `cfscan` 标签。服务模式会安装到 `C:\actions-runner-cfscan`，并把目录权限授予 `NETWORK SERVICE`；前台模式默认装在用户目录。注册完成后回到仓库 `Settings → Actions → Runners`，确认 runner 显示为 **Idle**。

> 如果提示“无法加载文件，因为在此系统上禁止运行脚本”，先在当前窗口执行 `Set-ExecutionPolicy -Scope Process Bypass`，或用 `powershell -ExecutionPolicy Bypass -File .\scripts\setup-self-hosted-runner.ps1 ...` 运行。

> 如果提示找不到 Git：脚本会尝试用 winget 安装；也可以手动安装 [Git for Windows](https://git-scm.com/download/win) 后重跑。

### 4. 手动触发一次

`Actions` → `Scan Cloudflare IPs (IPv4 + IPv6)` → `Run workflow`

第一次运行需要下载 Python 3.12 和 CloudflareSpeedTest（约 40 MB），国内可能稍慢。成功后会看到机器人自动提交：

```text
chore: update cf ips 2026-11-25 22:10
```

之后每 6 小时（北京时间 04:30 / 10:30 / 16:30 / 22:30）自动运行。

### 5. 配置订阅

把 raw 链接填入对应项目的优选配置：

- **edgetunnel**：填到「自定义优选 / 自定义订阅汇聚」框，支持多个链接（一行一个）；
- **cfnew**：填到「优选 IP 来源 URL」框，只支持单个链接。

```text
https://raw.githubusercontent.com/你的用户名/best-cf-ips-v4v6/main/best-cf-ip-scanned-top20.txt
```

可选档位：`top20` / `top50` / `top100` / `top200` / `top400`。每个档位都包含前一个档位的内容，选一个即可，多选会重复。

jsDelivr 加速（有缓存，更新可能延迟数小时）：

```text
https://cdn.jsdelivr.net/gh/你的用户名/best-cf-ips-v4v6@main/best-cf-ip-scanned-top20.txt
```

若只要 IPv4 或只要 IPv6，把文件名换成对应的 `best-cf-ipv4-...` / `best-cf-ipv6-...` 即可。cfnew 只能填一个链接，想同时用 v4 和 v6 时选混合文件，或分两次切换。

## 本机手动运行

不依赖 GitHub Actions，也可以直接在本机生成结果：

```powershell
# 快速验证（约 1 分钟，输出 top20/50/100）
.\scripts\run-scan.ps1 -Mode quick

# 正式扫描（约 2~5 分钟，输出 top20~400）
.\scripts\run-scan.ps1 -Mode full

# 扫描并自动提交推送
.\scripts\run-scan.ps1 -Mode full -Commit
```

直接调用 Python 也可以：

```powershell
python src/scan.py --family both --v4-samples 0 --v6-samples 1500 `
    --counts 20,50,100,200,400 --enrich 500
```

## 参数说明

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--family` | `both` | `both` / `v4` / `v6` |
| `--v4-samples` | `0` | IPv4 候选 `/24` 数量，`0` 表示全部（约 5955 个） |
| `--v6-samples` | `1500` | IPv6 随机地址数量 |
| `--counts` | `20,50,100,200,400` | 输出档位 |
| `--ports` | `443` | 输出端口，多个用逗号分隔并轮换（如 `443,2053,2083,2096,8443`） |
| `--enrich` | `500` | 识别 colo 的 IP 数量，自动不低于最大档位 |
| `--threads` | `200` | CFST 测速线程数 |
| `--ping-times` | `4` | 每个 IP 的探测次数 |
| `--scan-port` | `443` | 测速端口 |
| `--colo-workers` | `24` | colo 识别并发数 |
| `--colo-timeout` | `3.0` | 单次 colo 请求超时（秒） |
| `--no-colo` | 关闭 | 跳过 colo 识别，国家统一输出 `XX` |
| `--no-refresh-prefixes` | 关闭 | 不联网刷新 IPv4 段，直接用内置列表 |
| `--refresh-v6` | 关闭 | 联网刷新 IPv6 段列表（默认用内置副本，避免 GitHub raw 超时） |
| `--cfst` | 自动查找 | 手动指定 `cfst.exe` 路径 |
| `--out-dir` | 仓库根目录 | 输出目录 |
| `--work-dir` | `work/` | 临时文件与诊断 CSV 目录 |

GitHub Actions 手动触发时可以调整 `family`、`v4_samples`、`v6_samples`；其余参数在 `.github/workflows/scan.yml` 里改。

## 工作原理

```text
Cloudflare 官方 IPv4 段 ──┐
                          ├─→ 生成候选 IP ─→ CFST TCPing 延迟测速 ─→ 按延迟排序
XIU2 实测可用 IPv6 /48 段 ─┘                                              │
                                                                          ↓
                                     对最快的 N 个 IP 请求 /cdn-cgi/trace（TLS SNI）
                                                                          │
                                             读取 colo（HKG/SIN/LAX...）──→ 映射国家代码
                                                                          │
                                                          生成带国旗的 topN 文本
```

几个关键设计：

- **IPv4 每个 `/24` 取一个随机 IP**：和 CFST 的默认采样一致，约 5955 个候选，兼顾覆盖面和速度。
- **IPv6 只用实测可用的 `/48` 段**：Cloudflare 官方 IPv6 段大多是 `/32`，在 `/32` 里随机地址几乎全部超时（本地实测 0/30），所以采用 XIU2 维护的 `ipv6.txt` 列表，再在每个 `/48` 内随机。
- **国旗来自边缘 colo，不是 IP 归属地**：Cloudflare 是 anycast，同一个 IP 在不同地区会被调度到不同边缘节点；IP 地理库通常只会显示 Cloudflare 注册地（美国），没有参考价值。
- **只测延迟**：优选 IP 主要用于 TLS 握手/建连，下载速度受本地带宽和 CF 限速影响更大，且下载测速会让扫描时间成倍增加。

## 常见问题

**为什么 IPv6 结果全是美国？**

因为你的运营商把 Cloudflare IPv6 的 anycast 路由到了洛杉矶（LAX）等美国节点。国旗标注的是**实际落地的边缘节点**，不是 IP 注册地。这是线路调度结果，不是 bug。如果哪天线路改走香港/新加坡，结果会自动变成 HK/SG。

**为什么延迟和 `ping` 的结果不一样？**

本项目测的是到 443 端口的 TCP 握手延迟（TCPing），和 ICMP ping 不是一回事；而且 CFST 会对每个 IP 探测多次取平均。

**扫出来的 IP 很少或为空？**

- 检查本机能否访问 `speed.cloudflare.com:443`；
- 检查防火墙/安全软件是否拦截了 `cfst.exe`；
- 查看 `work/scan-result.csv` 和 Actions 日志；
- 如果 IPv6 全部失败，先确认本机有公网 IPv6（`curl -6 https://ifconfig.co` 能返回地址）。

**GitHub 下载 CloudflareSpeedTest 失败怎么办？**

手动下载 [cfst_windows_amd64.zip](https://github.com/XIU2/CloudflareSpeedTest/releases)，解压出 `cfst.exe`，放到 `C:\cfst\cfst.exe`，然后在 `.github/workflows/scan.yml` 的 Scan 步骤里加一行：

```yaml
--cfst C:\cfst\cfst.exe `
```

放在 `python src/scan.py` 的参数里即可。这样不依赖每次运行时的 GitHub release 下载。

**runner 一直显示 Offline？**

- 前台模式：`run.cmd` 窗口是否还开着；
- 服务模式：管理员 PowerShell 执行 `Get-Service actions.runner.*` 查看状态；
- 电脑休眠/关机时 runner 也会离线，定时任务会排队等待。

**定时任务没有按点运行？**

GitHub 的 `schedule` 在高峰期可能延迟几分钟到几十分钟；另外电脑必须开机且 runner 在线。公开仓库连续 60 天无活动会被暂停定时任务，但本项目每 6 小时自动提交，通常不会触发。

**能直接用 GitHub 官方 runner 吗？**

可以手动运行 `scan-hosted.yml` 验证代码，但它没有 IPv6，而且出口在国外，结果只作为预览 artifact 上传，不会覆盖正式结果。

**`#` 后面的国旗乱码？**

文件是 UTF-8 编码，客户端需要按 UTF-8 解析。Windows 记事本旧版本可能显示异常，用 VS Code 或浏览器打开确认即可。

**IPv6 地址为什么要加方括号？**

`[2606:4700::1]:443` 才能和「冒号分隔端口」区分开。edgetunnel 的纯文本解析器对不带方括号的 IPv6 会解析失败，本项目已统一加方括号。

## 数据来源与致谢

- [XIU2/CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest)：测速核心（GPL-3.0），本项目在运行时下载其官方 release，不将二进制提交到仓库；`src/data/cf_ipv6_prefixes.txt` 来自其 `ipv6.txt` 列表。
- [Cloudflare 官方 IP 段](https://www.cloudflare.com/ips/)：IPv4 候选来源。
- [Cloudflare 官方 colo 数据](https://cloudflare.com/data/cloudflare-colos.json)：IATA 机场码 → 国家代码映射。
- [LancelotRar/best-cf-ips](https://github.com/LancelotRar/best-cf-ips)：输出格式参考。

## 免责声明

本项目仅用于网络质量测试与学习研究。请遵守当地法律法规及 Cloudflare 服务条款，不要用于任何违法用途。扫描产生的流量很小，但请自行承担使用风险。

## License

MIT（`src/data/cf_ipv6_prefixes.txt` 来自 GPL-3.0 项目，仅作为数据列表使用并保留出处）。
