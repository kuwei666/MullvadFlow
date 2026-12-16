# MullvadFlow — Mullvad VPN Windows 全自动智能分流工具

> **国内网站与软件走本地宽带直连，国外网站与 AI 服务走 Mullvad WireGuard 隧道。**  
> 专为解决 Mullvad VPN 官方 Windows 客户端「只能按软件分流、不能按域名/IP 自动规则分流」的痛点打造。

[English README](./README.en.md)

---

## 为什么需要 MullvadFlow？

[Mullvad VPN](https://mullvad.net/) 隐私口碑极佳，但它的 Windows 官方客户端只内置了「按应用排除（Split Tunneling）」，**不支持按域名或 GeoSite/GeoIP 自动分流**。直接全局开 Mullvad 时，国内用户通常会遇到：

- 访问国内网站（百度、B站、淘宝、QQ、微信、网盘、DeepSeek 等）绕地球一圈、延迟飙升甚至被拦截；
- 不能在同一个浏览器里一边流畅用 **ChatGPT / Claude / Google / GitHub / Antigravity**，一边直连国内网站与 **DeepSeek**；
- 自己把 Mihomo (Clash Meta) 接到 Mullvad 内置 SOCKS5（`10.64.0.1:1080`）后，在浏览器并发请求下频发 `5.000s i/o timeout` 超时断流；
- 手机热点下 Mullvad 默认 QUIC/MASQUE 混淆容易出现分片黑洞；
- Mullvad 后台自动切节点后把高优先级网卡 DNS 重写回 `10.64.0.1`，导致已排除直连的国内软件把域名解析成海外 CloudFront CDN 而超时或 403；
- 断网或隧道波动时脚本退出卡死、留下死代理或死 `127.0.0.1` DNS 导致整机断网。

**MullvadFlow 把以上所有坑全部工程化解决，开箱即用。**

---

## 核心特性

- **双 Mihomo 实例 + 纯内核态 WireGuard 直出（告别 `1080` SOCKS5 瓶颈）**
  - **主实例 B（`mihomo.exe`，监听 `127.0.0.1:7890` + `127.0.0.1:53`）**：自动加入 Mullvad 拆分隧道排除名单，`DIRECT` 流量真正走物理网卡直连国内。
  - **桥实例 A（`mihomo-bridge.exe`，监听 `127.0.0.1:17891`）**：不加入排除名单，配置 `interface-name: Mullvad` 强绑定隧道网卡，通过纯内核态 WireGuard 直出，绕过共享用户态 SOCKS5，**并发响应稳定在 1 秒级**。
- **断连防泄漏（Fail-Closed）**
  - 桥实例出站与独立 DNS（`10.64.0.1`）均强绑定 `Mullvad` 网卡；隧道一旦断开，所有国外连接与 DNS 查询在操作系统 Socket 绑定层即被硬拦截（`bind4` 失败），**0 流量泄漏到物理网卡**，重连后无需重启桥进程自动恢复。
  - 主/桥规则首部显式配置 `NETWORK,UDP,REJECT`，堵死 Mihomo 在 `udp: false` 下隐式回落 `DIRECT` 的源码级泄漏路径。
  - 启动时在接管系统代理前先执行 **桥出口门禁校验**（验证 `am.i.mullvad.net` 的 `mullvad_exit_ip=true`），校验不过立即回滚。
- **双网卡分流 DNS 与防漂移闭环**
  - 主实例接管本机 DNS（`127.0.0.1:53`），国内域名走阿里/腾讯 DoH，国外与 AI 核心域名走代理 DoH，避免国内排除软件被解析到海外 CDN。
  - 守夜人（`Guard.ps1`）每 30 秒巡检，Mullvad 切节点把低跃点网卡 DNS 改回 `10.64.0.1` 时自动拉回 `127.0.0.1`；断连时临时还原 DNS 且保留备份（`-KeepBackup`），重连后自动恢复接管。
- **热点防黑洞**：启动时自动检测 Mullvad `anti-censorship` 模式，若为易黑洞的 `auto`/`quic` 自动切为 `shadowsocks`。
- **8 秒安全完整退出（绝不卡死）**：点击「关闭分流」按 `停守夜人 → 先关系统代理 → 还原 DNS → 断开 Mullvad 并停托盘与服务 → 补偿复核网卡 DNS → 停双核` 顺序执行，完全不依赖公网可达性，彻底杜绝退出死锁与死 DNS。
- **零依赖原生 WinForms 桌面控制面板**：用 Windows 自带 .NET Framework 4.x 编译，无需安装 Visual Studio 或 .NET SDK，一键「开启分流 / 关闭分流 / 刷新状态」。
- **100% 源码透明**：仓库不包含任何预编译黑盒 `.exe`/`.dll`，内核由官方脚本拉取，GUI 与 Win32 封装全部由本地源码一键编译。

---

## 架构总览

```mermaid
flowchart LR
    App["浏览器 / AI 工具 / 系统应用"] -->|"HTTP/SOCKS5 127.0.0.1:7890"| Main["mihomo 主实例 B\n(已加入 Mullvad 拆分隧道排除)"]
    App -->|"系统 DNS 127.0.0.1:53"| Main
    Main -->|"国内域名 / GeoSite:cn / DeepSeek"| NIC["物理网卡 (WLAN/以太网)\n真·国内直连"]
    Main -->|"国外域名 / ChatGPT / Google / GitHub"| Bridge["mihomo-bridge 桥实例 A\n127.0.0.1:17891\n(interface-name: Mullvad + 独立 10.64.0.1 DNS)"]
    Bridge -->|"内核态 WireGuard 直出\n(断连时 bind4 硬拦截防泄漏)"| WG["Mullvad 虚拟网卡\n→ 海外出口"]
    CNApp["排除名单国内软件\n(微信/QQ/网盘/DSH)"] -->|"直连物理网卡 + 127.0.0.1:53 国内解析"| NIC
```

---

## 快速开始（3 步上手）

### 前置条件
- Windows 10 / 11（64 位，自带 PowerShell 5.1 与 .NET Framework 4.x）
- 已安装并登录 [Mullvad VPN 官方 Windows 客户端](https://mullvad.net/download/vpn/windows)（建议在 Mullvad 客户端中选择低延迟美西/日新节点）

### 第 1 步：克隆仓库并下载 Mihomo 内核与规则库
在 PowerShell 中进入项目目录运行：

```powershell
git clone https://github.com/kuwei666/MullvadFlow.git
cd MullvadFlow

# 自动从 MetaCubeX 官方 Releases 下载 mihomo.exe、GeoIP.dat、GeoSite.dat 并预检配置
.\Setup-Core.ps1
```
> 若当前网络直连 GitHub 较慢，可先开 Mullvad 或传代理参数：`.\Setup-Core.ps1 -Proxy http://127.0.0.1:7890`。

### 第 2 步：编译原生桌面控制面板（无需安装任何 SDK）
```powershell
# 编译 lib\W.K.dll 与 app\MullvadFlow.exe，并在桌面创建快捷方式
.\Build-App.ps1 -CreateShortcut
```

### 第 3 步：一键开启分流
- **图形界面**：双击桌面 `MullvadFlow` 快捷方式（或 `app\MullvadFlow.exe`），点 **「一键开启分流」** 即可。
- **命令行方式**（管理员 PowerShell）：
  ```powershell
  .\Start-MullvadSmart.ps1                  # 启动分流 + 系统代理 + 分流 DNS + 守夜人
  .\Start-MullvadSmart.ps1 -Status          # 查看当前运行状态（无需管理员）
  .\Start-MullvadSmart.ps1 -Stop            # 仅停止分流，保留 Mullvad 连接
  .\Start-MullvadSmart.ps1 -FullExit        # 完整退出：停分流 + 还原代理/DNS + 断开并停止 Mullvad
  ```

---

## 进阶用法

### 1. 自动扫描并排除本机国内软件（推荐）
对于不走系统代理的桌面软件（微信、QQ、网易云、网盘、DeepSeek Harness 等），可一键扫描生成 `cn-apps.txt` 并写入 Mullvad 排除名单：

```powershell
.\Get-CnAppList.ps1 -IncludeRunning
.\Start-MullvadSmart.ps1 -ExcludeCnApps
```

### 2. 指定校园网 / 公司内网自动禁用分流（可选）
如果你希望连上特定 Wi-Fi 时自动禁用代理且拒绝启动 VPN：
1. 复制 `config\blocked-ssids.example.txt` 为 `config\blocked-ssids.txt`；
2. 每行填入一个 Wi-Fi 名称关键字即可（桌面端、启动脚本、守夜人三端同步生效）。

### 3. 自定义分流规则
- 国外/国内域名规则与 DNS 策略都在 `core\config.yaml` 中，已预置 OpenAI / ChatGPT / Anthropic / Claude / Google / Antigravity / GitHub 优先走代理，DeepSeek / 微信 / QQ / 百度 / 淘宝 / B站 / Windows 连通性探测优先直连。
- 修改后运行 `.\core\mihomo.exe -d .\core -f .\core\config.yaml -t` 校验语法即可。

---

## 常见问题（FAQ）

<details>
<summary><b>Q1：为什么不直接用 Mullvad 内置的 10.64.0.1:1080 SOCKS5？</b></summary>

实测 Mullvad 节点内置的 `10.64.0.1:1080` 共享用户态 SOCKS5 在高并发浏览器/AI 请求下延迟波动极大，容易撞上 Mihomo 硬编码的 5 秒 TCP 拨号超时（并发失败率可达 36%–65%）。改用桥实例 `type: direct` + `interface-name: Mullvad` 直走内核态 WireGuard 后，并发耗时稳定在 1 秒左右且零超时。
</details>

<details>
<summary><b>Q2：为什么需要在 Mullvad 设置里选 Shadowsocks 或让脚本自动切换？</b></summary>

国内手机热点 / 运营商 CGNAT 环境下，Mullvad 默认的 QUIC/MASQUE 混淆容易触发 UDP 分片黑洞导致“显示已连接但打不开网页”。`Start-MullvadSmart.ps1` 启动时会自动检测并切换为 `shadowsocks` 混淆以保持稳定。
</details>

<details>
<summary><b>Q3：如果异常断电导致残留了 127.0.0.1 DNS 或系统代理怎么办？</b></summary>

以管理员身份运行一次 `.\Restore-Network.ps1` 或 `.\Start-MullvadSmart.ps1 -Stop`，即可按 `state\dns-backup.json` 中记录的网卡 GUID 精准恢复原 DNS 与系统代理。
</details>

<details>
<summary><b>Q4：杀毒软件/SmartScreen 对本地编译的 MullvadFlow.exe 弹窗正常吗？</b></summary>

正常。`app\MullvadFlow.exe` 和 `lib\W.K.dll` 是通过 `Build-App.ps1` 在你本机直接从明文 C# 源码编译生成的，没有商业代码签名。你可以先完整审阅 `app\MullvadFlow.cs` 和 `lib\W.K.cs` 后再编译。
</details>

---

## 项目结构

```text
MullvadFlow/
├── Start-MullvadSmart.ps1        # 主启动/停止/完整退出/状态/自检引擎
├── Guard.ps1                     # 守夜人后台守护进程（30s 巡检、防 DNS 漂移、故障自愈）
├── Restore-Network.ps1           # 独立 DNS/代理安全恢复脚本（支持 -KeepBackup 与 GUID 匹配）
├── Clear-Cache.ps1               # 运行期日志截尾与缓存清理
├── Get-CnAppList.ps1             # 一键扫描本机国内软件生成 Split Tunneling 名单
├── Setup-Core.ps1                # 一键从官方 Release 下载 Mihomo 内核与 Geo 数据
├── Build-App.ps1                 # 一键用系统内置 csc.exe 编译桌面端与辅助 DLL
├── app/
│   ├── MullvadFlow.cs            # 原生 WinForms 桌面控制面板源码
│   └── mullvad.ico               # 图标
├── lib/
│   └── W.K.cs                    # 提权上下文回退调用 mullvad.exe 的最小 Win32 P/Invoke 源码
├── core/
│   ├── config.yaml               # 主实例分流规则与分流 DNS 配置
│   └── bridge.yaml               # 桥实例纯 WireGuard 直出 + 独立 DNS + Fail-Closed 配置
├── config/
│   └── blocked-ssids.example.txt # 可选禁用 Wi-Fi 名单模板
└── cn-apps.example.txt           # 国内软件排除清单示例
```

---

## 致谢与许可

- 核心分流引擎基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 与 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)（使用时请遵守其各自开源协议）。
- 本项目自身脚本与桌面端代码采用 [MIT License](./LICENSE) 开源。
- 本项目仅用于合规网络研究与提升合法 VPN 客户端的本地路由体验，请遵守所在地法律法规。
