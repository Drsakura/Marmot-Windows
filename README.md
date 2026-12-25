# marmot-Windows · 土拨鼠

**Tuboshu** 是适配 [tsubasa-x](https://github.com/Drsakura/tsubasa-x) 的 Windows 桌面客户端。粘贴设备链接，选中节点，按 **Enter** 即可连接或切换。支持节点分组、TUN 分流和本地用量统计。

采用 Tauri 2 和 Rust，内置 Yamabiko 310.34（Wire v2）及 Wintun。仅供非商业用途。

## 下载 v0.2.2

| Windows 10 / 11 x64 | 使用方式 |
| --- | --- |
| [安装版 EXE](https://github.com/Drsakura/marmot-Windows/releases/download/v0.2.2/Tuboshu-0.2.2-setup-x64.exe) | 安装后从开始菜单打开 Tuboshu |
| [便携版 ZIP](https://github.com/Drsakura/marmot-Windows/releases/download/v0.2.2/Tuboshu-0.2.2-win-x64.zip) | 完整解压后运行 Tuboshu.exe |
| [SHA-256 校验文件](https://github.com/Drsakura/marmot-Windows/releases/download/v0.2.2/Tuboshu-0.2.2-SHA256SUMS.txt) | 可用 PowerShell 的 `Get-FileHash` 核对下载文件 |

![连接页，展示节点分组、连接开关和链路详情](docs/connection.png)

<details>
<summary>查看用量页 · 两张截图均为模拟数据</summary>

![用量页，展示流量占比、时段分布和域名排行](docs/usage.png)

</details>

## 本机使用

1. 退出旧版后，运行安装包或解压整个便携包。安装版在开始菜单创建 Tuboshu 快捷方式。便携版请将 WebView2Loader.dll 保留在 EXE 旁。两版共享当前用户的节点库，卸载保留数据。系统需要 Windows 10/11 x64 和 WebView2 Runtime。推荐在受保护、可信的目录中运行，程序尚未签名。
2. 普通权限运行 Tuboshu.exe。在服务器执行 tbsx link --device 01（按设备编号替换），复制电脑自己的链接。在「连接」页面按 Ctrl+V，或点击「导入节点」。可一次导入多行。不要公开完整链接或将同一设备凭据共享给其他终端。
3. 单击选中节点，按 Enter 或点击右侧连接开关。首次连接会请求管理员权限。开关向右变绿表示核心已启动，看到「已连接」表示核心报告安全会话已建立，实际出口和目标网站可达性需另行验证。电脑上同时运行其他 TUN 可能冲突。
4. 右键节点可移动分组、编辑、复制链接或删除。右键自建分组可改名或移除分组。上下拖动分隔条调整日志高度。双击分隔条复位。
5. 切换节点使用受控重启。再次点击开关停止核心，已授权的助手保留到窗口退出。切换、断开、崩溃或休眠恢复时流量可能直连。**本版没有断线保护，也不保证特定服务的固定出口。**

### 启动时提示拒绝访问或 WebView2 错误

某些受限构建目录下的 EXE 带有 Windows 低完整性标记，无法写入普通应用数据目录。请将便携版 ZIP 完整解压到个人应用目录（例如 `%LOCALAPPDATA%\Programs`），从解压后的目录启动。无需删除节点库或修改系统权限。新版会先检查本地数据目录能否写入，WebView2 初始化失败时再尝试独立缓存。

## 用量

按本地自然日、周一开始的自然周和自然月查看，最多保留最近 32 天。箭头翻期，悬停查看小时或每日流量。

- 左侧总量与节点用量来自核心累计计数。右侧环图、域名和应用排行按定时采样的连接字节计算，占比以已计量连接为分母。Windows 上的系统直连仅尝试补计可识别的 IPv4 TCP 连接，使用每条连接的 TCP EStats 字节计数。不记录载荷。
- 短连接、采样间隔中的尾部流量、部分直连和无法归属的流量会遗漏。旧版只有按天汇总的节点用量，无法补出历史明细。直连节省只是已采样直连字节的估计，不能当作运营商或 VPS 账单。每天保留至多 240 个目的地和 100 个应用的独立条目，超出后合并到“其他”。
- 直连候选依据 [Yamabiko 310.34 网段表](https://github.com/AFK-in-RL/yamabiko/tree/v310.34/internal/countries) 在本地匹配代理域名曾访问的 CN 注册 IPv4 地址。注册地不能保证实际地理位置或服务适合直连。确认后只添加精确域名（如 `=a.example.cn`），不扩展到子域名，不自动重连。下次连接选择「仅白名单直连」生效。
- 默认开启明细统计。设置里可关闭下次连接的明细采样，断开后可清空历史。域名、目标 IP 和应用名随节点库在本机加密保存，不向外部归属查询服务发送。

## LocalSend 和局域网发现

在设置中启用「局域网设备发现」（默认开），下次连接生效。使用物理默认网卡，针对 LocalSend、mDNS、SSDP 三个 IPv4 组播地址尝试添加有时限的临时主机路由。只清理本次创建的路由，不修改默认路由、系统防火墙或物理网卡优先级。可在「连接 → 链路详情」查看网卡与路由数量。路由就绪不保证应用实际收到了组播。

同一局域网的两台设备各打开 LocalSend。若列表里看不到对方，先尝试用对方的物理网卡局域网 IP 手动发送，区分设备发现与传输故障。默认使用 TCP/UDP 53317。另检查手机端 VPN 是否允许局域网、无线客户端隔离和 LocalSend 防火墙权限。打印机的发现方式因设备而异。

## 功能边界

- 支持 tsubasa-x 的 UDP 设备链接，需有 /24 私网 IPv4 设备地址（ip 或 tun）。支持 obfs=tls/none、paths=1–16、fec=true/false。缺省为 1 路、FEC 开。入口端口是链接中实际给出的端口，并发数不等于端口数量。暂不支持旧版无地址链接、订阅及任意 TOML 导入。
- 连接前切换分流。默认「仅白名单直连」关闭国家网段自动直连和域名自动判断，直连清单在设置中填写。清单默认空，未内置外部规则库。「官方智能分流」采用 cn 和自动 DNS 判断。「全局」不加载直连清单。系统例外路由、局域网、共享 IP 以及应用自带 DNS 都可能影响最终结果。
- 节点库与用量保存在当前账户的本地应用数据目录（通常为 %LOCALAPPDATA%\com.iswayne.tuboshu\profiles.dpapi），由 Windows DPAPI 保护。运行时在受限的 ProgramData 会话目录内写入明文 TOML，正常停止时清理，异常终止可能残留。控制接口为本机 Unix socket。连接日志记录客户端事件，不记录完整链接或核心原始输出。
- 用量按本地日期累加核心上报的字节数，约每 10 秒保存一次，异常退出可能损失末尾样本。RTT 与链路详情仅在连接后显示，取决于核心上报。10M 测速由系统 curl 请求 Cloudflare 的 10,000,000 字节测试文件，按当前路由计速，不能证明特定出口。
- 首版没有托盘、自动更新、热切换、断线保护、自动回退及批量离线测速。使用前请先在非敏感环境验证连接、路由和退出恢复。

## 从源代码构建

ui 是本地网页界面，无需 npm 构建。src-tauri 是主程序与同一程序的 --helper 模式。engine 保存上游原始文件，构建脚本校验核心与 DLL 的 SHA-256 并将它们编入程序。

请使用 PowerShell 7、稳定 Rust MSVC 工具链、Visual Studio C++ Build Tools、Windows SDK 和 WebView2 Runtime。运行 `./build.ps1 -Test` 构建便携版并执行 Rust 测试。运行测试需要允许本地命名管道及 Unix socket。`node tests/ui.cjs` 需要 Playwright 与 Edge，测试只模拟 IPC。首次运行 UI 测试前请创建 `.tools` 目录，用于保存截图。

用 PowerShell 7 运行 `./build.ps1 -Test -Installer` 可同时生成便携包、安装包和校验文件，需安装 NSIS 3.11 并将 makensis.exe 加入 PATH。用 `node tests/ledger.mjs` 检查用量汇总。内置 cn-v4.bin 由 `node tools/cn-networks.cjs networks.gz` 从对应版本 Yamabiko 的 internal/countries/networks.gz 抽取，沿用上游声明和许可。

## 上游声明

Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)

Yamabiko 和 Tsubasa 采用 PolyForm Noncommercial 1.0.0。上游项目 https://github.com/AFK-in-RL/yamabiko/releases/tag/v310.34 。保留发行包中的 LICENSE、NOTICE 和 THIRD-PARTY-LICENSES.txt。商用需另行取得授权。
