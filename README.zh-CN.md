[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Español](README.es.md)

<p align="center">
  <img src="docs/screenshots/app-icon.png" alt="Open Clean Up" width="96" />
</p>

# open-clean-up

[![CI](https://github.com/qjx12388/open-clean-up/actions/workflows/ci.yml/badge.svg)](https://github.com/qjx12388/open-clean-up/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.1.0-blue.svg)](https://github.com/qjx12388/open-clean-up/releases/tag/v0.1.0)
[![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%26%20Intel-000000.svg?logo=apple)](https://github.com/qjx12388/open-clean-up)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg?logo=rust)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-green.svg)](https://github.com/qjx12388/open-clean-up)

一款用 Rust 编写的高性能、安全优先的 macOS 磁盘清理**桌面应用（`Open Clean Up.app`）**、命令行工具（CLI）与交互式终端界面（TUI）。项目直接构建在 Darwin APFS 原生系统调用之上（`getattrlistbulk`、`AT_REALDEV`、`F_GETPATH`、`O_RESOLVE_BENEATH`、`AT_NODELETEBUSY`、`RENAME_EXCL`），在实现每秒数百万条目级扫描吞吐的同时，通过强类型能力令牌与 12 条安全不变量确保绝不会误删 macOS 重要系统文件、已签名应用内部文件、iCloud 占位文件或用户个人数据。

> **默认安全：** 所有变更类命令在未显式传入 `--apply` 时均仅以**只读 Dry-Run 预览模式**运行（桌面应用与 TUI 中的所有危险操作均默认打开聚焦“取消”的确认弹窗）；删除操作默认移动至 **macOS 废纸篓**（支持通过只追加审计日志与 `open-clean-up restore` 配合 `RENAME_EXCL` 安全恢复），仅在显式请求时才执行永久删除。

---

## 界面预览

### 桌面应用（`Open Clean Up.app` — 纯 Rust + GPUI）

| 智能关怀中心（Smart Care） | 垃圾清理与检查器（Cleanup） |
| :---: | :---: |
| ![GUI Smart Care](docs/screenshots/gui-smart-care-zh.png) | ![GUI Cleanup](docs/screenshots/gui-cleanup.png) |

| 空间透镜 — 交互气泡（Space Lens） | 我的杂项 — 大文件与旧文件（My Clutter） |
| :---: | :---: |
| ![GUI Space Lens](docs/screenshots/gui-space-lens.png) | ![GUI My Clutter](docs/screenshots/gui-my-clutter.png) |

### CLI 与交互式 TUI（`open-clean-up`）

| 交互式 TUI — 智能清理（Smart Cleanup） | 交互式 TUI — 空间透镜（Space Lens） |
| :---: | :---: |
| ![TUI Smart Cleanup](docs/screenshots/tui-smart-cleanup.png) | ![TUI Space Lens](docs/screenshots/tui-space-lens.png) |

| 删除确认弹窗（默认聚焦“取消”） | CLI — `doctor` 与 `scan` |
| :---: | :---: |
| ![TUI Confirm Modal](docs/screenshots/tui-confirm-modal.png) | ![CLI Doctor & Scan](docs/screenshots/cli-doctor-scan.png) |

---

## 核心功能

- **原生 macOS 桌面应用（`Open Clean Up.app`）**：
  - 纯 Rust **GPUI** 桌面界面（`#![forbid(unsafe_code)]`，零 Electron / WebView），内置定制 macOS 应用图标 `AppIcon.icns`。
  - **7 大 CleanMyMac 风格功能模块**与快捷键导航：`智能关怀`（`⌘1`）、`垃圾清理`（`⌘2`）、`性能优化`（`⌘3`，支持安全查看与启停用户级 `LaunchAgents` 及系统维护）、`应用程序`（`⌘4`）、`我的杂项`（`⌘5`，可排序大文件/旧文件与四阶段 `BLAKE3` 查重）、`空间透镜`（`⌘6`，等比发光交互气泡视图）与 `恢复与安全`（`⌘7`）。
  - 原生 macOS 菜单栏（`Open Clean Up`、`文件`、`编辑`、`视图`、`窗口`、`帮助`）、标准快捷键（`⌘R` 刷新、`⌘M` 最小化、`⌃⌘F` 全屏、`Esc` 取消）、标题栏双击放大/还原与 Dock 重新打开支持。
  - **实时 5 语言界面切换**（`English`、`简体中文`、`日本語`、`한국어`、`Español`），可通过侧边栏语言按钮或菜单栏即时切换并持久化至 `config.toml`。
- **智能清理与 45 条声明式规则**：覆盖 4 大分类（`SystemUserJunk`、`Developer`、`Browsers`、`Trash`）与 4 级风险分层（`Safe`、`Moderate`、`Risky`、`Manual`）：
  - **系统与用户垃圾（10 条规则）**：第三方应用缓存（`~/Library/Caches/*`，自动跳过 Apple 与正在运行的应用）、应用日志、崩溃诊断报告、Apple 邮件缓存附件（`Mail Downloads`）、超过 24 小时的 `$TMPDIR` 与用户拥有的 `/private/tmp` 临时文件、损坏 `.plist` 校验、失效 `LaunchAgents` 检测，以及需提权的系统缓存与日志。
  - **开发者清理（27 条规则，含 15 个 `WholeDir` 原子化工具缓存）**：Xcode（`DerivedData`、`DeviceSupport`、`Archives`、`CoreSimulator/Caches`）、Homebrew、Cargo（`registry/cache`、`registry/src`、`git/checkouts`——绝不触碰 `~/.cargo/bin` 或凭证）、`npm`、`yarn`、`pnpm`、`bun`、`pip`、`uv`、SwiftPM、CocoaPods、Go（`go-build` 及只读权限 `go/pkg/mod`）、Gradle、Maven 与 JetBrains IDE 缓存。Docker Desktop、OrbStack、Colima、CoreSimulator 设备镜像、Ollama 与 HuggingFace 严格归为 `Manual` 仅展示大小与官方清理命令，绝不直接 `rm -rf`。
  - **浏览器缓存清理（6 条规则，仅清缓存）**：Safari、Chrome、Arc、Edge、Brave、Firefox 的磁盘/代码/GPU/ServiceWorker 缓存，浏览器运行时自动跳过。
  - **废纸篓清理（2 条规则）**：`~/.Trash` 及本地可写外置卷的 `/Volumes/<vol>/.Trashes/<uid>`。
- **应用彻底卸载与残留（孤立文件）查找**：
  - 纯 Rust 零子进程解析 Mach-O `LC_CODE_SIGNATURE`（提取 `CS_CodeDirectory` 的 `identOffset` 与 `teamOffset`）。
  - 跨全部已安装应用对 `<TeamID>.*` `Group Containers` 进行引用计数，只要同厂商其他应用仍在，即保留共享容器。
  - 浅层索引嵌套辅助组件（`Contents/Library`、`LoginItems`、`Helpers`、`XPCServices`、`PlugIns`、`Frameworks`、`jbr`、JetBrains JCEF 插件）并对共享 Helper 引用计数，彻底消除误报并防止单应用卸载破坏共享组件。
  - 支持 `--reset`（仅重置应用缓存/配置，保留 `.app` 本体），且仅在 `--apply` 且获批时才调用 `launchctl bootout` 卸载用户 LaunchAgent。
- **空间透镜磁盘分析器（`analyze`）**：基于 Arena `DirNode` 按真实 APFS 物理分配字节数（`alloc_bytes`）汇总排序，硬链接去重，支持 GUI 气泡与 TUI 交互式下钻、移入废纸篓及访达定位（`o`）。
- **大文件与旧文件 Top-K 查找（`large`）**：采用有界最小堆（`O(K * threads)` 内存占用），无需将百万级路径驻留内存即可按大小与修改时间筛选。
- **四阶段重复文件查找（`dupes`）**：精确大小分桶 → `F_NOCACHE` 4 KiB 头尾 `blake3` 哈希 → `F_NOCACHE` 128 KiB 全量 `blake3` 哈希 → APFS 克隆感知的可回收空间统计。强制至少保留 1 份副本并拦截同 inode 硬链接对（`I11`）。
- **只追加审计日志与 `RENAME_EXCL` 安全恢复（`restore`）**：每次删除均记录到 `~/Library/Application Support/open-clean-up/audit/<tx-id>.jsonl`，恢复时通过 Darwin `renameatx_np(..., RENAME_EXCL)` 保证原子化且绝不覆盖已有目标文件。
- **APFS 本地快照与现代系统维护（`snapshots`、`maintenance`、`doctor`）**：查看/瘦身本地时间机器 APFS 快照（`tmutil`）、刷新 DNS（`dscacheutil` + `mDNSResponder`）、重置快速查看缓存（`qlmanage`），以及零弹窗 SIP/FDA/APFS 环境诊断。
- **5 标签页交互式 `ratatui` TUI 与 `--json` CLI**：后台线程流式推送 `ScanProgress` 并支持 `Esc`/`c` 即时取消；确认弹窗默认焦点锁定在“取消”；RAII 守卫确保退出或 panic 时必定恢复终端状态；全部子命令均支持纯净无 ANSI 的 `--json` 输出。

---

## 明确排除的 macOS 过时伪优化

`open-clean-up` 坚决不实现在现代 macOS 上适得其反或破坏系统完整性的传统清理项：

- **绝不删减 `.lproj` 多语言文件**：修改 `.app` 包内任何文件都会破坏 `_CodeSignature/CodeResources` 与 Apple Silicon 上的 AMFI/Gatekeeper 代码签名校验。
- **绝不使用 `lipo` 瘦身通用二进制（Universal Binary）**：同样会导致签名与公证失效，触发 `SIGKILL (Code Signature Invalid)` 或“应用已损坏”错误。
- **绝不提供“释放内存” / `purge`**：macOS 动态统一缓冲区缓存会按需瞬时回收空闲内存，强行 `purge` 只会清空热缓存、拖慢系统。
- **绝不运行已废弃的 `periodic` daily/weekly/monthly 脚本**：Apple 已在 macOS Sequoia 15+ 正式移除（由 `launchd` 取代）。
- **绝不触碰浏览器 Cookie、已保存密码（`Login Data`）、历史记录、书签、扩展或 IndexedDB**：浏览器规则严格限定在可再生缓存目录内。

---

## 安全架构

- **严格的 `unsafe` 边界隔离**：`ocu-safety`、`ocu-core`、`ocu-cli` 与 `ocu-gui` 均在 crate 根启用 `#![forbid(unsafe_code)]`，全部 Darwin 系统调用与 Foundation FFI 仅集中在经过审计的最小化 `ocu-sys` crate 中。
- **不可伪造的删除能力令牌**：所有删除执行器只接收字段全部私有的 `DeletionPermit<'a>`，该令牌**只能**由 `SafetyGate::authorize()` 在全部 12 条安全不变量通过后签发，原始 `PathBuf` 无法直接流入任何删除逻辑。

### 12 条安全不变量（`I1`–`I12`）

| 编号 | 安全不变量 | 强制实现机制 |
|---|---|---|
| **I1** | 绝不触发 iCloud/FileProvider 占位文件下载 | `main()` 入口第一步调用 `setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, PROCESS, OFF)` |
| **I2** | 绝不修改密封系统卷（SSV）、只读卷或非本地挂载点 | 通过 `fstatat(AT_REALDEV)` 区分物理 SSV 与 Data 卷；`fstatfs` 强制校验本地、可写、非虚拟文件系统 |
| **I3** | 严禁跨挂载点遍历或删除 | 校验 `entry.real_dev == root.real_dev && entry.st_dev == root.st_dev` 并剪枝 `DIR_MNTSTATUS_*` |
| **I4** | 不可绕过的内置硬黑名单（`HardDenylist`） | 内核 `F_GETPATH` 规范化 + Unicode NFC 与完整大小写折叠（含 `ß`/`STRAẞE`）+ 关键目录 `(real_dev, ino)` 钉扎 |
| **I5** | 白名单优先的严格作用域约束 | 锚点目录与删除目标必须满足 `(AllowlistScope, DeleteScope)` 匹配；`RelativeNoDotDot` 在类型层杜绝 `..` 穿越 |
| **I6** | 绝不跟随符号链接并免疫 TOCTOU 竞态 | 使用 `O_NOFOLLOW_ANY` / `O_RESOLVE_BENEATH`，删前二次核验 `(real_dev, ino, gen_count, kind)`，`unlinkat` 附带 `AT_SYMLINK_NOFOLLOW_ANY \| AT_RESOLVE_BENEATH` |
| **I7** | 云同步根目录与占位文件绝不触碰 | 硬拒绝 `SF_DATALESS`（`0x40000000`），剪枝 `EF_IS_SYNC_ROOT`（`0x4`）及 `CloudStorage`/`Mobile Documents` |
| **I8** | 受保护 BSD 标志绝不触碰 | 硬拒绝 `SF_RESTRICTED`、`SF_NOUNLINK`、`SF_FIRMLINK`、`SF_IMMUTABLE`、`UF_IMMUTABLE`、`UF_DATAVAULT` |
| **I9** | 已签名应用包内部完整不可侵犯 | 硬拦截 `.app`/`.framework`/`.appex`/`.xpc`/`.kext`/`.dext`/`.plugin` 内部任意路径；仅允许在精确第三方 `.app` 根执行整体卸载 |
| **I10** | 自动跳过运行中应用与被占用文件 | `libproc` 进程 + 二进制 plist Bundle ID 匹配；内核 `AT_NODELETEBUSY` + 失败即拦截的 `libproc` 打开句柄回退检测 |
| **I11** | 硬链接陷阱与重复文件防护 | 按 `(real_dev, ino)` 去重统计大小；内核 `AT_UNIQUE`（`nlink == 1`）守卫；禁止删除同 inode 硬链接重复对 |
| **I12** | 废纸篓失败绝不降级删除与无覆盖恢复 | `NSFileManager::trashItemAtURL` 失败**绝不**回退到 `unlink`；`--dry-run` 零变更系统调用；`restore` 使用 `RENAME_EXCL` |

### 对抗性文件系统与工作区测试（`T1`–`T11`）

全部 **94 项工作区测试**均零警告通过，其中包含 **27 项 GUI 测试**（覆盖状态机、非英语加载态清除、弹窗多语言、菜单栏结构/勾选与隔离工作线程）以及 11 项隔离 APFS 对抗性安全测试（`T1`–`T11`），实测覆盖直接/中间/悬空符号链接逃逸、`..` 与 serde 反序列化路径穿越、1,000 次并发 TOCTOU 替换竞态、APFS 大小写折叠（`Straße`/`STRASSE`）、双向 NFC/NFD 规范化绕过、真实宿主 SSV 与 Data `AT_REALDEV` 分离、硬链接陷阱、签名应用包内部保护、子进程打开文件句柄占用拦截、云占位/BSD 标志拦截，以及废纸篓 `0o500` 权限失败不降级与篡改日志恢复拒绝。

---

## 性能表现

在 Apple Silicon（macOS 27.3.1，8 颗性能核，APFS）上通过 Criterion 基准测试与只读实机验证：

| 测试场景 | 实测结果 | 说明 |
|---|---|---|
| 20,420 条目 APFS 合成基准（`apfs_bench`） | **7.40–9.48 ms** | **2.15M–2.76M 条目/秒**（比 `std::fs` 快 **4.1×–5.3×**） |
| `open-clean-up orphans --json` | **0.28 s** | 较初版 `7.44 s` 提速 **26.6×** |
| `open-clean-up analyze ~/Library/Caches --json` | **0.54 s** | 179k 条目（约 342k 条目/秒） |
| `open-clean-up scan --tier safe --json` | **2.93 s** | 454k 文件（97.7% 耗时在 XNU 内核态） |
| `open-clean-up scan --tier all --json` | **4.76 s** | 883k 文件，357 候选项（97.7% 耗时在 XNU 内核态） |
| `blake3` 8 KiB 局部哈希 vs 1 MiB 全量哈希 | **4.39 µs vs 546.98 µs** | 局部预筛快 **125×** |

---

## 安装方式

### 1. macOS 桌面应用（`Open Clean Up.app` — GitHub Release `v0.1.0`）

前往 [`v0.1.0` Release 页面](https://github.com/qjx12388/open-clean-up/releases/tag/v0.1.0) 下载对应架构的应用包：

- **Apple Silicon（`arm64`）：** `Open-Clean-Up-0.1.0-aarch64-apple-darwin.app.zip`
- **Intel（`x86_64`）：** `Open-Clean-Up-0.1.0-x86_64-apple-darwin.app.zip`
- **通用二进制（Universal）：** `Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip`
- **校验文件：** `SHA256SUMS.txt`

```bash
# 示例：下载 Universal 桌面应用并校验 SHA-256
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

ditto -x -k Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip /Applications
open -a "/Applications/Open Clean Up.app"
```

> **提示：** Release `.app` 应用包使用 ad-hoc 签名（未经过 Apple Developer 公证）。若首次打开时 macOS Gatekeeper 弹窗提示，请右键选择“打开”，或执行 `xattr -dr com.apple.quarantine "/Applications/Open Clean Up.app"`。

### 2. macOS CLI 与 TUI（`open-clean-up` — GitHub Release `v0.1.0`）

- **Apple Silicon（`arm64`）：** `open-clean-up-0.1.0-aarch64-apple-darwin.tar.gz`
- **Intel（`x86_64`）：** `open-clean-up-0.1.0-x86_64-apple-darwin.tar.gz`
- **通用二进制（Universal）：** `open-clean-up-0.1.0-universal-apple-darwin.tar.gz`
- **校验文件：** `SHA256SUMS.txt`

```bash
# 示例：下载 Universal CLI 二进制并校验 SHA-256
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/open-clean-up-0.1.0-universal-apple-darwin.tar.gz
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

tar -xzf open-clean-up-0.1.0-universal-apple-darwin.tar.gz
install -m 755 open-clean-up /usr/local/bin/open-clean-up
open-clean-up --version
```

### 3. 通过 Cargo 从 Git 安装 CLI

```bash
cargo install --git https://github.com/qjx12388/open-clean-up.git ocu-cli
```

### 4. 从源码编译

需要 macOS、Xcode Command Line Tools 及 Rust 2024 edition（`rustc >= 1.99`）：

```bash
git clone https://github.com/qjx12388/open-clean-up.git
cd open-clean-up

# 编译 CLI 与 TUI
cargo build --release
./target/release/open-clean-up doctor

# 编译、打包并 ad-hoc 签名桌面应用
./scripts/package-app.sh /Applications
codesign --force --deep --sign - "/Applications/Open Clean Up.app"
open -a "/Applications/Open Clean Up.app"
```

---

## 使用示例

```bash
# 在交互式终端直接启动 5 标签页 ratatui TUI
open-clean-up

# 严格只读的主机、SIP/FDA、内核能力与 APFS 诊断
open-clean-up doctor
open-clean-up doctor --json

# 只读扫描预览（支持按风险等级、分类及 Manual 信息项筛选）
open-clean-up scan --tier safe
open-clean-up scan --tier all --category dev --include-manual --json

# 清理 Safe 级别垃圾（默认 dry-run，传入 --apply 移入废纸篓）
open-clean-up clean --tier safe
open-clean-up clean --tier safe --apply
open-clean-up clean --tier moderate --category dev --rule homebrew-cache --apply --yes

# 预览或卸载应用及其非共享残留（或使用 --reset 仅重置缓存/配置）
open-clean-up uninstall "ExampleApp"
open-clean-up uninstall "com.example.app" --reset --apply
open-clean-up uninstall "/Applications/ExampleApp.app" --apply

# 查找（并可选清理）已卸载应用的孤立残留（Risky 级别，默认 dry-run）
open-clean-up orphans
open-clean-up orphans --apply

# 空间透镜磁盘分析（TTY 下进入交互式视图，--json 输出结构化结果）
open-clean-up analyze ~/Library/Caches
open-clean-up analyze ~/Library/Caches --json

# 查找大文件与旧文件 Top-K（支持人性化大小与时长格式）
open-clean-up large ~/Downloads --min-size 100M --older-than 90d --limit 50

# 四阶段字节级重复文件查找（只读；强制保留至少 1 份）
open-clean-up dupes ~/Downloads --min-size 1M

# 查看审计事务列表并通过 RENAME_EXCL 安全恢复
open-clean-up restore --list
open-clean-up restore <tx-id> --dry-run
open-clean-up restore <tx-id>

# 查看或瘦身本地 APFS 时间机器快照
open-clean-up snapshots list
open-clean-up snapshots thin --bytes 10G --urgency 2
open-clean-up snapshots thin --bytes 10G --urgency 2 --apply

# 现代 macOS 可选维护操作（未传 --apply 时仅预览命令）
open-clean-up maintenance
open-clean-up maintenance flush-dns --apply
open-clean-up maintenance reset-quicklook --apply
```

### 配置文件（`~/.config/open-clean-up/config.toml`）

`protect_paths` 严格采用**只追加（append-only）**语义：仅在内置不可变 `HardDenylist` 之上追加额外保护路径，绝不会削弱系统或个人数据保护规则。

```toml
# 可选：桌面应用界面语言（"en"、"zh-CN"、"ja"、"ko"、"es"）
language = "zh-CN"

# 额外禁止扫描与删除的路径（只追加）
protect_paths = [
  "~/Library/Caches/com.example.important-cache",
  "/Users/demo/Projects/archive",
]

# 永久跳过的声明式规则 ID
exclude_rules = [
  "maven-repo",
  "xcode-archives",
]

# `open-clean-up large` 默认阈值
default_min_large_mb = 100
default_old_days = 90

# 可选：自定义只追加审计与恢复日志目录
# audit_dir = "~/Library/Application Support/open-clean-up/audit"
```

---

## 架构概览

| Crate | `unsafe` 策略 | 核心职责 |
|---|---|---|
| `ocu-sys` | 唯一允许隔离 Darwin FFI（`#![deny(unsafe_op_in_unsafe_fn)]`） | `getattrlistbulk`、`getattrlistat`、`openat`/`unlinkat`（`O_RESOLVE_BENEATH`、`AT_REALDEV`、`AT_NODELETEBUSY`、`AT_UNIQUE`）、`F_GETPATH`、`setiopolicy_np`、`libproc`、`NSFileManager::trashItemAtURL`、`renameatx_np(RENAME_EXCL)`、APFS 快照 |
| `ocu-safety` | `#![forbid(unsafe_code)]` | 不可变 `HardDenylist`、NFC+大小写折叠规范化、`VerifiedRootDir`、签名包与运行进程守卫、不可伪造 `DeletionPermit<'a>`、`SafetyGate`、`T1`–`T11` 对抗测试集 |
| `ocu-core` | `#![forbid(unsafe_code)]` | 并行 APFS 扫描器、45 条声明式规则（`WholeDir` + `ChildrenOf`）、Mach-O 应用与嵌套 Helper 索引及孤立文件检测、空间透镜 Arena 分析器、Top-K 堆、四阶段 `blake3` 查重器、执行器、JSONL 审计/恢复、`doctor`、APFS 容量与安全 `LaunchAgents` 检查、`AppConfig` 语言配置 |
| `ocu-cli` | `#![forbid(unsafe_code)]` | `clap` 命令行接口、全局 `--json` 输出、大小/时长解析、带默认取消弹窗与 RAII `TerminalGuard` 的 5 标签页 `ratatui` 交互界面 |
| `ocu-gui` | `#![forbid(unsafe_code)]` | 纯 Rust GPUI macOS 桌面应用（`Open Clean Up.app`），含 7 大模块、Smart Care 中心、空间透镜气泡布局、原生菜单栏、窗口控制、定制图标与 5 语言界面国际化 |

---

## 开源协议

本项目采用双重许可，您可任选其一：

- **MIT License**
- **Apache License, Version 2.0**
