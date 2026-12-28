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

A high-performance, safety-first macOS disk cleanup **desktop app (`Open Clean Up.app`)**, CLI, and interactive TUI written in Rust. Built directly on Darwin APFS syscalls (`getattrlistbulk`, `AT_REALDEV`, `F_GETPATH`, `O_RESOLVE_BENEATH`, `AT_NODELETEBUSY`, `RENAME_EXCL`), `open-clean-up` delivers multi-million-entry-per-second scans while mathematically guaranteeing it never accidentally deletes critical macOS system files, signed app interiors, iCloud stubs, or personal data.

> **Safe by default:** Every mutating command runs as a strictly read-only **dry-run preview** unless `--apply` is explicitly passed (and every destructive action in the desktop app and TUI opens a **Cancel-default confirmation modal**). Deletions move items to the **macOS Trash** (recoverable via our append-only audit journal and `open-clean-up restore` using `RENAME_EXCL`) unless permanent deletion is explicitly requested.

---

## Screenshots

### Desktop App (`Open Clean Up.app` — Pure Rust + GPUI)

| Smart Care Hub | Cleanup & Inspector |
| :---: | :---: |
| ![GUI Smart Care](docs/screenshots/gui-smart-care.png) | ![GUI Cleanup](docs/screenshots/gui-cleanup.png) |

| Space Lens — Bubble Universe | My Clutter — Large & Old Files |
| :---: | :---: |
| ![GUI Space Lens](docs/screenshots/gui-space-lens.png) | ![GUI My Clutter](docs/screenshots/gui-my-clutter.png) |

### CLI & Interactive TUI (`open-clean-up`)

| Interactive TUI — Smart Cleanup | Interactive TUI — Space Lens |
| :---: | :---: |
| ![TUI Smart Cleanup](docs/screenshots/tui-smart-cleanup.png) | ![TUI Space Lens](docs/screenshots/tui-space-lens.png) |

| Confirmation Modal (Cancel-Default) | CLI — `doctor` & `scan` |
| :---: | :---: |
| ![TUI Confirm Modal](docs/screenshots/tui-confirm-modal.png) | ![CLI Doctor & Scan](docs/screenshots/cli-doctor-scan.png) |

---

## Features

- **Native macOS Desktop App (`Open Clean Up.app`):**
  - Pure-Rust **GPUI** desktop interface (`#![forbid(unsafe_code)]`, zero Electron/WebView) with custom macOS `AppIcon.icns`.
  - **7 CleanMyMac-inspired modules** with keyboard navigation: `Smart Care` (`⌘1`), `Cleanup` (`⌘2`), `Performance` (`⌘3`, including safe user `LaunchAgents` inspection/toggle and maintenance tasks), `Applications` (`⌘4`), `My Clutter` (`⌘5`, sortable Large & Old Files + 4-stage `BLAKE3` Duplicates), `Space Lens` (`⌘6`, interactive proportional glowing bubble universe), and `Restore & Safety` (`⌘7`).
  - Native macOS menu bar (`Open Clean Up`, `File`, `Edit`, `View`, `Window`, `Help`), standard shortcuts (`⌘R` refresh, `⌘M` minimize, `⌃⌘F` full screen, `Esc` cancel), titlebar double-click zoom/restore, and Dock reopen support.
  - **Live 5-language UI** (`English`, `简体中文`, `日本語`, `한국어`, `Español`) switchable from the sidebar pill or menu bar and persisted in `config.toml`.
- **Smart Cleanup & 45 Declarative Rules** across 4 categories (`SystemUserJunk`, `Developer`, `Browsers`, `Trash`) and 4 impact tiers (`Safe`, `Moderate`, `Risky`, `Manual`):
  - **System & User Junk (10 rules):** Third-party user caches (`~/Library/Caches/*`, skipping Apple & running apps), logs, crash/diagnostic reports, Apple Mail cached attachments (`Mail Downloads`), stale `$TMPDIR` and user-owned `/private/tmp` files (`>24h`), broken `.plist` validation, dangling `LaunchAgents`, and opt-in root system caches/logs.
  - **Developer Cleanup (27 rules, incl. 15 atomic `WholeDir` tool caches):** Xcode (`DerivedData`, `DeviceSupport`, `Archives`, `CoreSimulator/Caches`), Homebrew, Cargo (`registry/cache`, `registry/src`, `git/checkouts` — never `~/.cargo/bin` or credentials), `npm`, `yarn`, `pnpm`, `bun`, `pip`, `uv`, SwiftPM, CocoaPods, Go (`go-build` & read-only `go/pkg/mod`), Gradle, Maven, and JetBrains IDE caches. Heavy VM/model stores (Docker Desktop, OrbStack, Colima, CoreSimulator devices, Ollama, HuggingFace) are strictly `Manual` info-only with CLI prune hints — never raw `rm -rf`.
  - **Browsers — Cache-Only (6 rules):** Safari, Chrome, Arc, Edge, Brave, and Firefox disk/code/GPU/ServiceWorker caches only, automatically skipped whenever the browser is running.
  - **Trash Bins (2 rules):** `~/.Trash` and mounted local writable external volume `.Trashes/<uid>`.
- **App Uninstaller & Orphan Finder:**
  - Pure-Rust Mach-O `LC_CODE_SIGNATURE` parser (`CS_CodeDirectory` `identOffset` + `teamOffset`) with zero subprocess overhead.
  - Ref-counts `<TeamID>.*` `Group Containers` across all installed apps (preserving shared vendor containers when sibling apps remain).
  - Indexes shallow nested helpers (`Contents/Library`, `LoginItems`, `Helpers`, `XPCServices`, `PlugIns`, `Frameworks`, `jbr`, JetBrains JCEF plugins) and ref-counts shared helpers to prevent false-positive orphans and preserve shared components on single-app uninstall.
  - Supports `--reset` (wipe app state/caches while keeping the `.app`) and calls `launchctl bootout` **only** when applying authorized removals.
- **Space-Lens Disk Analyzer (`analyze`):** Arena-backed `DirNode` directory rollup ranked by physical APFS `alloc_bytes`, hardlink-deduplicated, with interactive GUI bubbles and TUI drill-down, Trash staging, and Finder reveal (`o`).
- **Top-K Large & Old Files (`large`):** Bounded min-heap (`O(K * threads)` RAM) filtering by physical size and age without retaining millions of paths in memory.
- **4-Stage Duplicate Finder (`dupes`):** Size bucketing → 4 KiB head+tail `F_NOCACHE` `blake3` → 128 KiB full `F_NOCACHE` `blake3` → APFS clone-aware reclaimable byte accounting. Enforces `>= 1` retained copy and rejects same-inode hardlink pairs (`I11`).
- **Audit Journal & Safe Restore (`restore`):** Append-only JSONL transactions (`~/Library/Application Support/open-clean-up/audit/<tx-id>.jsonl`) and atomic non-overwriting restores via Darwin `renameatx_np(..., RENAME_EXCL)`.
- **APFS Snapshots & Opt-in Maintenance (`snapshots`, `maintenance`, `doctor`):** Inspect/thin local Time Machine APFS snapshots (`tmutil`), flush DNS (`dscacheutil` + `mDNSResponder`), reset QuickLook cache (`qlmanage`), and run zero-prompt SIP/FDA/APFS diagnostics.
- **Interactive 5-Tab `ratatui` TUI & `--json` CLI:** Background worker threads streaming `ScanProgress` with instant `Esc`/`c` cancellation, Cancel-focused confirmation modal, RAII terminal restoration on exit/panic, and clean machine-readable `--json` output across all subcommands.

---

## Explicitly Excluded macOS Myths

`open-clean-up` deliberately refuses to implement legacy or harmful "cleaner" tricks that break modern macOS:

- **No `.lproj` localization stripping** — mutating files inside `.app` bundles breaks `_CodeSignature/CodeResources`, notarization, and Apple Silicon AMFI/Gatekeeper enforcement.
- **No `lipo` Universal Binary thinning** — invalidates code signatures and triggers `SIGKILL (Code Signature Invalid)` / "App is damaged" errors.
- **No "Free Up RAM" / `purge`** — macOS dynamically reclaims unified buffer cache on demand; forcing `purge` evicts warm caches and slows down your Mac.
- **No legacy `periodic` daily/weekly/monthly scripts** — deprecated and removed by Apple in macOS Sequoia 15+ (replaced by `launchd`).
- **No touching browser cookies, saved passwords (`Login Data`), history, bookmarks, extensions, or IndexedDB** — browser rules target regenerable disk caches only.

---

## Safety Architecture

- **Strict `unsafe` Isolation:** `#![forbid(unsafe_code)]` is enforced at the crate roots of `ocu-safety`, `ocu-core`, `ocu-cli`, and `ocu-gui`. Every Darwin syscall and Foundation FFI call lives exclusively in the small, audited `ocu-sys` crate.
- **Unforgeable Capability Tokens:** All deletion engines accept only `DeletionPermit<'a>` (all fields private), which can **only** be minted by `SafetyGate::authorize()` after every invariant passes. Raw `PathBuf`s can never reach deletion code.

### 12 Enforced Safety Invariants (`I1`–`I12`)

| ID | Invariant | Enforcement Mechanism |
|---|---|---|
| **I1** | Never materialize iCloud/FileProvider stubs | `setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, PROCESS, OFF)` runs first in `main()` |
| **I2** | Never mutate Sealed System Volume (SSV) or non-local/read-only mounts | `fstatat(AT_REALDEV)` distinguishes SSV from Data volume; `fstatfs` requires local, writable, non-virtual FS |
| **I3** | Zero mount-point crossings | `entry.real_dev == root.real_dev && entry.st_dev == root.st_dev` plus `DIR_MNTSTATUS_*` pruning |
| **I4** | Unbypassable immutable `HardDenylist` | Kernel `F_GETPATH` canonicalization + Unicode NFC & full case-folding (`ß`/`STRAẞE`) + pinned `(real_dev, ino)` inodes |
| **I5** | Strict allowlist-first scope | Every anchor root and delete target must match compatible `(AllowlistScope, DeleteScope)`; `..` statically rejected by `RelativeNoDotDot` |
| **I6** | Zero symlink following & TOCTOU immunity | `O_NOFOLLOW_ANY` / `O_RESOLVE_BENEATH`, pre-delete `(real_dev, ino, gen_count, kind)` re-stat, `unlinkat` with `AT_SYMLINK_NOFOLLOW_ANY \| AT_RESOLVE_BENEATH` |
| **I7** | Cloud sync roots & dataless stubs untouched | Hard-reject `SF_DATALESS` (`0x40000000`) and prune `EF_IS_SYNC_ROOT` (`0x4`) + `CloudStorage`/`Mobile Documents` |
| **I8** | Protected BSD flags untouched | Hard-reject `SF_RESTRICTED`, `SF_NOUNLINK`, `SF_FIRMLINK`, `SF_IMMUTABLE`, `UF_IMMUTABLE`, `UF_DATAVAULT` |
| **I9** | Signed bundle integrity inviolate | Hard-block any path inside `.app`, `.framework`, `.appex`, `.xpc`, `.kext`, `.dext`, `.plugin`; whole-app removal allowed only at exact third-party `.app` root |
| **I10** | Running apps & busy open files skipped | `libproc` process + binary-plist bundle ID matching; kernel `AT_NODELETEBUSY` + fail-closed `libproc` open-FD fallback |
| **I11** | Hardlink trap & duplicate safety | Deduplicate size by `(real_dev, ino)`; kernel `AT_UNIQUE` (`nlink == 1`) guard; forbid deleting same-inode duplicate pairs |
| **I12** | Trash non-downgrade & non-overwriting restore | `NSFileManager::trashItemAtURL` failures **never** fall back to `unlink`; `--dry-run` runs zero mutating syscalls; `restore` uses `RENAME_EXCL` |

### Adversarial & Workspace Verification (`T1`–`T11`)

All **94 workspace tests** — including **27 GUI tests** (covering state machines, non-English busy clearing, localized modals, menu bar structure/checkmarks, and sandboxed worker execution) and 11 isolated APFS adversarial tests (`T1`–`T11`) covering direct/intermediate/dangling symlinks, `..` traversal + serde bypass, 1,000-iteration concurrent TOCTOU swap races, APFS case-folding (`Straße`/`STRASSE`), bidirectional NFC/NFD normalization, live SSV vs Data `AT_REALDEV` separation, hardlink traps, signed bundle interior blocks, active open-FD child processes, dataless/cloud/BSD flags, and Trash `0o500` non-downgrade + tampered restore rejection — pass with zero warnings.

---

## Performance

Verified on Apple Silicon (macOS 27.3.1, 8 P-cores, APFS) using Criterion benchmarks and live read-only runs:

| Workload | Result | Notes |
|---|---|---|
| Synthetic 20,420-entry APFS fixture (`apfs_bench`) | **7.40–9.48 ms** | **2.15M–2.76M entries/sec** (**4.1×–5.3×** faster than `std::fs`) |
| `open-clean-up orphans --json` | **0.28 s** | **26.6×** faster than initial `7.44 s` baseline |
| `open-clean-up analyze ~/Library/Caches --json` | **0.54 s** | 179k entries (~342k entries/sec) |
| `open-clean-up scan --tier safe --json` | **2.93 s** | 454k files (97.7% XNU kernel time) |
| `open-clean-up scan --tier all --json` | **4.76 s** | 883k files, 357 candidates (97.7% XNU kernel time) |
| `blake3` 8 KiB partial vs full 1 MiB hash | **4.39 µs vs 546.98 µs** | **125×** faster partial duplicate pre-filter |

---

## Installation

### 1. macOS Desktop App (`Open Clean Up.app` — GitHub Release `v0.1.0`)

Download the archive for your architecture from the [`v0.1.0` Release](https://github.com/qjx12388/open-clean-up/releases/tag/v0.1.0):

- **Apple Silicon (`arm64`):** `Open-Clean-Up-0.1.0-aarch64-apple-darwin.app.zip`
- **Intel (`x86_64`):** `Open-Clean-Up-0.1.0-x86_64-apple-darwin.app.zip`
- **Universal (`arm64` + `x86_64`):** `Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip`
- **Checksums:** `SHA256SUMS.txt`

```bash
# Example: Universal macOS desktop app with SHA-256 verification
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

ditto -x -k Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip /Applications
open -a "/Applications/Open Clean Up.app"
```

> **Note:** Release `.app` bundles are ad-hoc signed (not Apple Developer notarized). If macOS Gatekeeper warns on first launch, right-click the app and choose **Open**, or run `xattr -dr com.apple.quarantine "/Applications/Open Clean Up.app"`.

### 2. macOS CLI & TUI (`open-clean-up` — GitHub Release `v0.1.0`)

- **Apple Silicon (`arm64`):** `open-clean-up-0.1.0-aarch64-apple-darwin.tar.gz`
- **Intel (`x86_64`):** `open-clean-up-0.1.0-x86_64-apple-darwin.tar.gz`
- **Universal (`arm64` + `x86_64`):** `open-clean-up-0.1.0-universal-apple-darwin.tar.gz`
- **Checksums:** `SHA256SUMS.txt`

```bash
# Example: Universal macOS CLI binary with SHA-256 verification
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/open-clean-up-0.1.0-universal-apple-darwin.tar.gz
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

tar -xzf open-clean-up-0.1.0-universal-apple-darwin.tar.gz
install -m 755 open-clean-up /usr/local/bin/open-clean-up
open-clean-up --version
```

### 3. Install CLI via Cargo (`git`)

```bash
cargo install --git https://github.com/qjx12388/open-clean-up.git ocu-cli
```

### 4. Build from Source

Requires macOS with Xcode Command Line Tools and Rust 2024 edition (`rustc >= 1.99`):

```bash
git clone https://github.com/qjx12388/open-clean-up.git
cd open-clean-up

# Build CLI & TUI
cargo build --release
./target/release/open-clean-up doctor

# Build, package, and ad-hoc sign the Desktop App
./scripts/package-app.sh /Applications
codesign --force --deep --sign - "/Applications/Open Clean Up.app"
open -a "/Applications/Open Clean Up.app"
```

---

## Usage Examples

```bash
# Launch the interactive 5-tab ratatui TUI (on a TTY)
open-clean-up

# Strictly read-only host, SIP/FDA, kernel capability & APFS diagnostics
open-clean-up doctor
open-clean-up doctor --json

# Read-only smart scan preview (all tiers, or filter by tier/category)
open-clean-up scan --tier safe
open-clean-up scan --tier all --category dev --include-manual --json

# Clean Safe-tier junk (dry-run by default; pass --apply to move to Trash)
open-clean-up clean --tier safe
open-clean-up clean --tier safe --apply
open-clean-up clean --tier moderate --category dev --rule homebrew-cache --apply --yes

# Preview or uninstall an app and its non-shared leftovers (or --reset caches/prefs only)
open-clean-up uninstall "ExampleApp"
open-clean-up uninstall "com.example.app" --reset --apply
open-clean-up uninstall "/Applications/ExampleApp.app" --apply

# Find (and optionally remove) orphaned Library leftovers (Risky tier, dry-run by default)
open-clean-up orphans
open-clean-up orphans --apply

# Space Lens disk analyzer (interactive TUI on TTY; structured output with --json)
open-clean-up analyze ~/Library/Caches
open-clean-up analyze ~/Library/Caches --json

# Top-K large & old files (human sizes and durations supported)
open-clean-up large ~/Downloads --min-size 100M --older-than 90d --limit 50

# 4-stage byte-identical duplicate finder (read-only; always preserves >= 1 copy)
open-clean-up dupes ~/Downloads --min-size 1M

# List append-only audit transactions and safely restore via RENAME_EXCL
open-clean-up restore --list
open-clean-up restore <tx-id> --dry-run
open-clean-up restore <tx-id>

# Local APFS Time Machine snapshots (list read-only, or preview/apply thinning)
open-clean-up snapshots list
open-clean-up snapshots thin --bytes 10G --urgency 2
open-clean-up snapshots thin --bytes 10G --urgency 2 --apply

# Modern opt-in macOS troubleshooting maintenance (dry-run unless --apply)
open-clean-up maintenance
open-clean-up maintenance flush-dns --apply
open-clean-up maintenance reset-quicklook --apply
```

### Configuration (`~/.config/open-clean-up/config.toml`)

`protect_paths` is strictly **append-only** — it adds extra protections on top of the immutable compiled-in `HardDenylist` and can never weaken built-in system or user-data guards.

```toml
# Optional UI language override for the Desktop App: "en", "zh-CN", "ja", "ko", "es"
language = "en"

# Extra paths that open-clean-up must never scan or delete (append-only)
protect_paths = [
  "~/Library/Caches/com.example.important-cache",
  "/Users/demo/Projects/archive",
]

# Declarative rule IDs to permanently skip
exclude_rules = [
  "maven-repo",
  "xcode-archives",
]

# Defaults for `open-clean-up large`
default_min_large_mb = 100
default_old_days = 90

# Optional override for the append-only audit & restore journal directory
# audit_dir = "~/Library/Application Support/open-clean-up/audit"
```

---

## Architecture

| Crate | `unsafe` Policy | Responsibility |
|---|---|---|
| `ocu-sys` | Isolated Darwin FFI only (`#![deny(unsafe_op_in_unsafe_fn)]`) | `getattrlistbulk`, `getattrlistat`, `openat`/`unlinkat` (`O_RESOLVE_BENEATH`, `AT_REALDEV`, `AT_NODELETEBUSY`, `AT_UNIQUE`), `F_GETPATH`, `setiopolicy_np`, `libproc`, `NSFileManager::trashItemAtURL`, `renameatx_np(RENAME_EXCL)`, APFS snapshots |
| `ocu-safety` | `#![forbid(unsafe_code)]` | Immutable `HardDenylist`, NFC+casefold canonicalization, `VerifiedRootDir`, signed-bundle & running-process guards, unforgeable `DeletionPermit<'a>`, `SafetyGate`, `T1`–`T11` adversarial suite |
| `ocu-core` | `#![forbid(unsafe_code)]` | Parallel APFS scanner, 45 declarative rules (`WholeDir` + `ChildrenOf`), Mach-O app/helper indexer & orphan finder, Space-Lens arena analyzer, Top-K heap, 4-stage `blake3` duplicate finder, executor, JSONL audit/restore, `doctor`, APFS capacity & safe `LaunchAgents` inspector, `AppConfig` language preference |
| `ocu-cli` | `#![forbid(unsafe_code)]` | `clap` CLI, global `--json` output, human size/duration parsers, interactive 5-tab `ratatui` TUI with Cancel-default modal & RAII `TerminalGuard` |
| `ocu-gui` | `#![forbid(unsafe_code)]` | Pure-Rust GPUI macOS desktop app (`Open Clean Up.app`) with 7 modules, Smart Care hub, Space Lens bubble layout, native macOS menu bar, window controls, custom `AppIcon.icns`, and 5-language i18n |

---

## License

Dual-licensed under either of:

- **MIT License**
- **Apache License, Version 2.0**

at your option.
