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

Rust で書かれた高速・安全性最優先の macOS ディスククリーンアップ **デスクトップアプリ（`Open Clean Up.app`）**、CLI、および対話型 TUI です。Darwin APFS の低レベルシステムコール（`getattrlistbulk`、`AT_REALDEV`、`F_GETPATH`、`O_RESOLVE_BENEATH`、`AT_NODELETEBUSY`、`RENAME_EXCL`）を直接活用し、毎秒数百万エントリ級のスキャン性能を実現しながら、重要な macOS システムファイル・署名済みアプリ内部・iCloud スタブ・個人データを決して誤削除しない設計になっています。

> **デフォルトで安全：** 変更を伴う全コマンドは、`--apply` を明示しない限り完全に読み取り専用の **ドライラン（Dry-Run）プレビュー** として動作します（デスクトップアプリ・TUI でも削除時は必ずキャンセル初期フォーカスの確認モーダルが表示されます）。削除はデフォルトで **macOS ゴミ箱** へ移動し（追記専用監査ログと `open-clean-up restore`／`RENAME_EXCL` により安全に復元可能）、明示的に指定した場合のみ完全削除を実行します。

---

## スクリーンショット

### デスクトップアプリ（`Open Clean Up.app` — 純 Rust + GPUI）

| スマートケア（Smart Care） | クリーンアップ＆インスペクタ（Cleanup） |
| :---: | :---: |
| ![GUI Smart Care](docs/screenshots/gui-smart-care-ja.png) | ![GUI Cleanup](docs/screenshots/gui-cleanup.png) |

| スペースレンズ — バブル表示（Space Lens） | 不要ファイル — 大容量＆古いファイル（My Clutter） |
| :---: | :---: |
| ![GUI Space Lens](docs/screenshots/gui-space-lens.png) | ![GUI My Clutter](docs/screenshots/gui-my-clutter.png) |

### CLI＆対話型 TUI（`open-clean-up`）

| 対話型 TUI — Smart Cleanup | 対話型 TUI — Space Lens |
| :---: | :---: |
| ![TUI Smart Cleanup](docs/screenshots/tui-smart-cleanup.png) | ![TUI Space Lens](docs/screenshots/tui-space-lens.png) |

| 確認モーダル（デフォルトはキャンセル） | CLI — `doctor` と `scan` |
| :---: | :---: |
| ![TUI Confirm Modal](docs/screenshots/tui-confirm-modal.png) | ![CLI Doctor & Scan](docs/screenshots/cli-doctor-scan.png) |

---

## 主な機能

- **ネイティブ macOS デスクトップアプリ（`Open Clean Up.app`）：**
  - 純 Rust 製 **GPUI** デスクトップ UI（`#![forbid(unsafe_code)]`、Electron/WebView 不使用）、カスタム `AppIcon.icns` 同梱。
  - **CleanMyMac 風の 7 モジュール**とショートカット操作：`スマートケア`（`⌘1`）、`クリーンアップ`（`⌘2`）、`パフォーマンス`（`⌘3`、安全なユーザー `LaunchAgents` の確認・切替およびメンテナンス）、`アプリ`（`⌘4`）、`不要ファイル`（`⌘5`、ソート可能な大容量・古いファイル＆4 段階 `BLAKE3` 重複検出）、`スペースレンズ`（`⌘6`、比例グロー発光バブル UI）、`復元と安全`（`⌘7`）。
  - ネイティブ macOS メニューバー（`Open Clean Up`、`ファイル`、`編集`、`表示`、`ウインドウ`、`ヘルプ`）、標準ショートカット（`⌘R` 更新、`⌘M` 最小化、`⌃⌘F` フルスクリーン、`Esc` 取消）、タイトルバーダブルクリック拡大・復元、Dock 再オープン対応。
  - **5 言語ライブ切替**（`English`、`简体中文`、`日本語`、`한국어`、`Español`）に対応し、選択内容は `config.toml` に保存されます。
- **スマートクリーンアップと 45 の宣言的ルール**（4 カテゴリ：`SystemUserJunk` / `Developer` / `Browsers` / `Trash`、4 段階の影響度：`Safe` / `Moderate` / `Risky` / `Manual`）：
  - **システム＆ユーザージャンク（10 ルール）：** サードパーティ製アプリキャッシュ（`~/Library/Caches/*`、Apple 製および実行中アプリを自動除外）、ログ、クラッシュ診断レポート、Apple メールのキャッシュ添付ファイル（`Mail Downloads`）、24 時間超の `$TMPDIR` およびユーザー所有 `/private/tmp` ファイル、破損 `.plist` 検証、リンク切れ `LaunchAgents`、および root 権限オプトインのシステムキャッシュ/ログ。
  - **開発者向けクリーンアップ（27 ルール、うち 15 個の `WholeDir` アトミックキャッシュ）：** Xcode（`DerivedData`、`DeviceSupport`、`Archives`、`CoreSimulator/Caches`）、Homebrew、Cargo（`registry/cache`、`registry/src`、`git/checkouts` — `~/.cargo/bin` や認証情報には一切触れません）、`npm`、`yarn`、`pnpm`、`bun`、`pip`、`uv`、SwiftPM、CocoaPods、Go（`go-build` と読み取り専用 `go/pkg/mod`）、Gradle、Maven、JetBrains IDE キャッシュ。Docker Desktop / OrbStack / Colima / CoreSimulator デバイス / Ollama / HuggingFace は安全のため `Manual`（サイズ表示と CLI 整理ヒントのみ）とし、直接 `rm -rf` しません。
  - **ブラウザキャッシュ専用クリーンアップ（6 ルール）：** Safari / Chrome / Arc / Edge / Brave / Firefox のディスク・コード・GPU・ServiceWorker キャッシュのみ対象。対象ブラウザの実行中は自動スキップします。
  - **ゴミ箱（2 ルール）：** `~/.Trash` およびマウント済みローカル書き込み可能外部ボリュームの `.Trashes/<uid>`。
- **アプリ完全アンインストーラー＆孤立残存ファイル検出：**
  - サブプロセスを起動しない純 Rust 製 Mach-O `LC_CODE_SIGNATURE` パーサー（`CS_CodeDirectory` の `identOffset` + `teamOffset` を直接抽出）。
  - 全インストール済みアプリ横断で `<TeamID>.*` の `Group Containers` を参照カウントし、同一ベンダーの他アプリが残っている共有コンテナを保護します。
  - ネストされたヘルパー（`Contents/Library`、`LoginItems`、`Helpers`、`XPCServices`、`PlugIns`、`Frameworks`、`jbr`、JetBrains JCEF プラグイン）を浅くインデックス化し、共有ヘルパーを参照カウントして誤検出や他アプリ破壊を防止します。
  - `--reset`（`.app` 本体を残して設定・キャッシュのみ初期化）に対応し、`launchctl bootout` は `--apply` 実行かつ認可済み項目に対してのみ呼び出します。
- **Space-Lens ディスク解析（`analyze`）：** Arena 構造の `DirNode` により APFS 物理割り当てサイズ（`alloc_bytes`）で集計・ハードリンク重複排除。GUI バブルおよび TUI でのドリルダウン、ゴミ箱移動ステージング、Finder 表示（`o`）に対応。
- **大容量・古いファイル Top-K 検索（`large`）：** 有界最小ヒープ（`O(K * threads)` メモリ）により数百万パスをメモリに保持せず高速抽出。
- **4 段階重複ファイル検索（`dupes`）：** サイズ分類 → `F_NOCACHE` 4 KiB 先頭+末尾 `blake3` → `F_NOCACHE` 128 KiB フル `blake3` → APFS クローンを考慮した解放可能バイト算出。必ず 1 コピー以上を保持し、同一 inode のハードリンク対を拒否（`I11`）。
- **監査ジャーナルと `RENAME_EXCL` 安全復元（`restore`）：** 追記専用 JSONL ログ（`~/Library/Application Support/open-clean-up/audit/<tx-id>.jsonl`）を記録し、Darwin `renameatx_np(..., RENAME_EXCL)` により既存ファイルを絶対に上書きせず復元します。
- **APFS スナップショット＆現代的メンテナンス（`snapshots`、`maintenance`、`doctor`）：** Time Machine ローカルスナップショット一覧/間引き（`tmutil`）、DNS フラッシュ（`dscacheutil` + `mDNSResponder`）、QuickLook キャッシュリセット（`qlmanage`）、TCC ダイアログを出さない SIP/FDA/APFS 診断。
- **5 タブ対話型 `ratatui` TUI ＆ `--json` CLI：** バックグラウンドスレッドによる `ScanProgress` ストリーミングと `Esc`/`c` 即時キャンセル、キャンセル初期フォーカスの確認モーダル、終了/panic 時に必ず端末を復帰する RAII ガード、全サブコマンドでの純粋な `--json` 出力。

---

## 明示的に除外した macOS の時代遅れな「迷信」機能

現代の macOS に害を及ぼす、あるいは無意味な従来のクリーナー機能は意図的に排除しています：

- **`.lproj` ローカライズ削除なし** — `.app` バンドル内部の改変は `_CodeSignature/CodeResources`・公証・Apple Silicon の AMFI/Gatekeeper 署名検証を破壊します。
- **`lipo` による Universal Binary スリミングなし** — コード署名を破損させ、`SIGKILL (Code Signature Invalid)` や「アプリケーションは壊れています」エラーを引き起こします。
- **「メモリ解放」/ `purge` なし** — macOS は統合バッファキャッシュを動的に回収するため、強制 `purge` はホットキャッシュを破棄して逆に動作を重くします。
- **廃止済み `periodic`（daily/weekly/monthly）スクリプトなし** — macOS Sequoia 15+ で Apple により正式廃止・削除済みです（`launchd` へ移行）。
- **ブラウザの Cookie・保存パスワード（`Login Data`）・履歴・ブックマーク・拡張機能・IndexedDB への接触なし** — 再生成可能なキャッシュのみを対象とします。

---

## セキュリティ・安全設計

- **厳格な `unsafe` 隔離：** `ocu-safety`、`ocu-core`、`ocu-cli`、`ocu-gui` のクレートルートで `#![forbid(unsafe_code)]` を強制。すべての Darwin システムコールおよび Foundation FFI は監査済みの最小クレート `ocu-sys` のみに隔離されています。
- **偽造不可能な能力トークン（`DeletionPermit`）：** 削除エンジンは全フィールド非公開の `DeletionPermit<'a>` のみを受け取り、すべての不変条件を通過した `SafetyGate::authorize()` だけが発行できます。生の `PathBuf` は削除処理へ到達できません。

### 12 の安全不変条件（`I1`–`I12`）

| ID | 不変条件 | 強制メカニズム |
|---|---|---|
| **I1** | iCloud/FileProvider スタブを実体化しない | `main()` 先頭で `setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, PROCESS, OFF)` を実行 |
| **I2** | 保護システムボリューム（SSV）や非ローカル/読み取り専用マウントを変更しない | `fstatat(AT_REALDEV)` で SSV と Data 巻を分離、`fstatfs` でローカル・書込可・非仮想 FS を強制 |
| **I3** | マウント境界を越えない | `entry.real_dev == root.real_dev && entry.st_dev == root.st_dev` および `DIR_MNTSTATUS_*` 枝刈り |
| **I4** | 回避不能な不変 `HardDenylist` | カーネル `F_GETPATH` 正規化 + Unicode NFC＆完全ケースフォールディング（`ß`/`STRAẞE`）+ 重要ディレクトリの `(real_dev, ino)` ピン留め |
| **I5** | ホワイトリスト優先の厳格スコープ | すべてのルートと対象が `(AllowlistScope, DeleteScope)` 整合を満たし、`RelativeNoDotDot` で `..` を型レベルで拒否 |
| **I6** | シンボリックリンク非追従＆TOCTOU 耐性 | `O_NOFOLLOW_ANY` / `O_RESOLVE_BENEATH`、削除直前の `(real_dev, ino, gen_count, kind)` 再検証、`unlinkat` の `AT_SYMLINK_NOFOLLOW_ANY \| AT_RESOLVE_BENEATH` |
| **I7** | クラウド同期ルート＆データレスファイル不干渉 | `SF_DATALESS`（`0x40000000`）拒否、`EF_IS_SYNC_ROOT`（`0x4`）および `CloudStorage`/`Mobile Documents` 枝刈り |
| **I8** | 保護 BSD フラグ不干渉 | `SF_RESTRICTED`、`SF_NOUNLINK`、`SF_FIRMLINK`、`SF_IMMUTABLE`、`UF_IMMUTABLE`、`UF_DATAVAULT` を完全拒否 |
| **I9** | 署名済みバンドル内部の完全性維持 | `.app`/`.framework`/`.appex`/`.xpc`/`.kext`/`.dext`/`.plugin` 内部のあらゆるパスを遮断；全体削除はサードパーティ `.app` ルートのみ許可 |
| **I10** | 実行中アプリ＆使用中ファイル保護 | `libproc` プロセス + バイナリ plist Bundle ID 照合；カーネル `AT_NODELETEBUSY` + fail-closed な `libproc` オープン FD 検出 |
| **I11** | ハードリンク罠・重複安全保護 | `(real_dev, ino)` によるサイズ重複排除；`AT_UNIQUE`（`nlink == 1`）保護；同一 inode 重複ペアの削除禁止 |
| **I12** | ゴミ箱非ダウングレード＆上書き禁止復元 | `NSFileManager::trashItemAtURL` 失敗時に `unlink` へフォールバック**しない**；`--dry-run` は変更 syscall ゼロ；`restore` は `RENAME_EXCL` を使用 |

### 敵対的 APFS ＆ ワークスペーステスト（`T1`–`T11`）

ワークスペース全体で **94 テスト**が警告ゼロで合格。**27 個の GUI テスト**（状態管理、非英語時の処理中解除、多言語確認モーダル、メニューバー構造/チェック状態、隔離ワーカー実行）と 11 個の隔離 APFS 敵対的テスト（`T1`–`T11`）を含みます。

---

## パフォーマンス

Apple Silicon（macOS 27.3.1、8 P-cores、APFS）での Criterion ベンチマークおよび実機読み取り専用計測結果：

| ワークロード | 計測結果 | 備考 |
|---|---|---|
| 合成 20,420 エントリ APFS ベンチ（`apfs_bench`） | **7.40–9.48 ms** | **2.15M–2.76M エントリ/秒**（`std::fs` 比 **4.1×–5.3×** 高速） |
| `open-clean-up orphans --json` | **0.28 秒** | 初期ベースライン `7.44 秒` 比 **26.6×** 高速化 |
| `open-clean-up analyze ~/Library/Caches --json` | **0.54 秒** | 179k エントリ（約 342k エントリ/秒） |
| `open-clean-up scan --tier safe --json` | **2.93 秒** | 454k ファイル（97.7% が XNU カーネル時間） |
| `open-clean-up scan --tier all --json` | **4.76 秒** | 883k ファイル、357 候補（97.7% が XNU カーネル時間） |
| `blake3` 8 KiB 部分ハッシュ vs 1 MiB 全量ハッシュ | **4.39 µs vs 546.98 µs** | 部分プレフィルタが **125×** 高速 |

---

## インストール

### 1. macOS デスクトップアプリ（`Open Clean Up.app` — GitHub Release `v0.1.0`）

[`v0.1.0` Release](https://github.com/qjx12388/open-clean-up/releases/tag/v0.1.0) からお使いのアーキテクチャ向けアーカイブを取得できます：

- **Apple Silicon (`arm64`):** `Open-Clean-Up-0.1.0-aarch64-apple-darwin.app.zip`
- **Intel (`x86_64`):** `Open-Clean-Up-0.1.0-x86_64-apple-darwin.app.zip`
- **Universal (`arm64` + `x86_64`):** `Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip`
- **チェックサム:** `SHA256SUMS.txt`

```bash
# 例：Universal デスクトップアプリのダウンロードと SHA-256 検証
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

ditto -x -k Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip /Applications
open -a "/Applications/Open Clean Up.app"
```

> **注意：** Release の `.app` バンドルは ad-hoc 署名済み（Apple Developer 公証なし）です。初回起動時に Gatekeeper の警告が表示された場合は、右クリック→「開く」を選択するか、`xattr -dr com.apple.quarantine "/Applications/Open Clean Up.app"` を実行してください。

### 2. macOS CLI＆TUI（`open-clean-up` — GitHub Release `v0.1.0`）

- **Apple Silicon (`arm64`):** `open-clean-up-0.1.0-aarch64-apple-darwin.tar.gz`
- **Intel (`x86_64`):** `open-clean-up-0.1.0-x86_64-apple-darwin.tar.gz`
- **Universal (`arm64` + `x86_64`):** `open-clean-up-0.1.0-universal-apple-darwin.tar.gz`
- **チェックサム:** `SHA256SUMS.txt`

```bash
# 例：Universal CLI バイナリのダウンロードと SHA-256 検証
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/open-clean-up-0.1.0-universal-apple-darwin.tar.gz
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

tar -xzf open-clean-up-0.1.0-universal-apple-darwin.tar.gz
install -m 755 open-clean-up /usr/local/bin/open-clean-up
open-clean-up --version
```

### 3. Cargo で CLI をインストール

```bash
cargo install --git https://github.com/qjx12388/open-clean-up.git ocu-cli
```

### 4. ソースからビルド

macOS、Xcode Command Line Tools、Rust 2024 edition（`rustc >= 1.99`）が必要です：

```bash
git clone https://github.com/qjx12388/open-clean-up.git
cd open-clean-up

# CLI＆TUI をビルド
cargo build --release
./target/release/open-clean-up doctor

# デスクトップアプリをビルド・パッケージ・ad-hoc 署名
./scripts/package-app.sh /Applications
codesign --force --deep --sign - "/Applications/Open Clean Up.app"
open -a "/Applications/Open Clean Up.app"
```

---

## 使い方

```bash
# 対話型 5 タブ ratatui TUI を起動（TTY 上で実行）
open-clean-up

# 読み取り専用のホスト・SIP/FDA・カーネル機能・APFS 診断
open-clean-up doctor
open-clean-up doctor --json

# 読み取り専用スキャンプレビュー
open-clean-up scan --tier safe
open-clean-up scan --tier all --category dev --include-manual --json

# Safe 階層のクリーンアップ（既定は dry-run、--apply でゴミ箱へ移動）
open-clean-up clean --tier safe
open-clean-up clean --tier safe --apply
open-clean-up clean --tier moderate --category dev --rule homebrew-cache --apply --yes

# アプリと非共有残存ファイルのアンインストール確認/実行（--reset で設定・キャッシュのみ初期化）
open-clean-up uninstall "ExampleApp"
open-clean-up uninstall "com.example.app" --reset --apply
open-clean-up uninstall "/Applications/ExampleApp.app" --apply

# アンインストール済みアプリの孤立残存ファイルを検出（Risky 階層、既定は dry-run）
open-clean-up orphans
open-clean-up orphans --apply

# Space Lens ディスク使用量解析
open-clean-up analyze ~/Library/Caches
open-clean-up analyze ~/Library/Caches --json

# 大容量・古いファイル Top-K 検索
open-clean-up large ~/Downloads --min-size 100M --older-than 90d --limit 50

# 4 段階重複ファイル検索（読み取り専用；常に 1 コピー以上保持）
open-clean-up dupes ~/Downloads --min-size 1M

# 監査トランザクション一覧と RENAME_EXCL による安全な復元
open-clean-up restore --list
open-clean-up restore <tx-id> --dry-run
open-clean-up restore <tx-id>

# ローカル APFS Time Machine スナップショットの確認/間引き
open-clean-up snapshots list
open-clean-up snapshots thin --bytes 10G --urgency 2
open-clean-up snapshots thin --bytes 10G --urgency 2 --apply

# 現代的な macOS トラブルシューティング（--apply なしはコマンド表示のみ）
open-clean-up maintenance
open-clean-up maintenance flush-dns --apply
open-clean-up maintenance reset-quicklook --apply
```

### 設定ファイル（`~/.config/open-clean-up/config.toml`）

`protect_paths` は厳格な**追記専用（append-only）**であり、組み込みの不変 `HardDenylist` に保護パスを追加することしかできません。

```toml
# オプション：デスクトップアプリの表示言語（"en"、"zh-CN"、"ja"、"ko"、"es"）
language = "ja"

# スキャン・削除対象から常に保護する追加パス（追記専用）
protect_paths = [
  "~/Library/Caches/com.example.important-cache",
  "/Users/demo/Projects/archive",
]

# 常にスキップする宣言的ルール ID
exclude_rules = [
  "maven-repo",
  "xcode-archives",
]

# `open-clean-up large` のデフォルト値
default_min_large_mb = 100
default_old_days = 90

# オプション：監査・復元ジャーナル保存先の上書き
# audit_dir = "~/Library/Application Support/open-clean-up/audit"
```

---

## アーキテクチャ

| クレート | `unsafe` ポリシー | 役割 |
|---|---|---|
| `ocu-sys` | 隔離 Darwin FFI のみ（`#![deny(unsafe_op_in_unsafe_fn)]`） | `getattrlistbulk`、`getattrlistat`、`openat`/`unlinkat`（`O_RESOLVE_BENEATH`、`AT_REALDEV`、`AT_NODELETEBUSY`、`AT_UNIQUE`）、`F_GETPATH`、`setiopolicy_np`、`libproc`、`NSFileManager::trashItemAtURL`、`renameatx_np(RENAME_EXCL)`、APFS スナップショット |
| `ocu-safety` | `#![forbid(unsafe_code)]` | 不変 `HardDenylist`、NFC+ケースフォールディング正規化、`VerifiedRootDir`、署名バンドル/実行プロセス保護、偽造不可 `DeletionPermit<'a>`、`SafetyGate`、`T1`–`T11` 敵対的テスト |
| `ocu-core` | `#![forbid(unsafe_code)]` | 並列 APFS スキャナ、45 の宣言的ルール（`WholeDir` + `ChildrenOf`）、Mach-O アプリ/ヘルパー索引＆孤立ファイル検出、Space-Lens Arena 解析、Top-K ヒープ、4 段階 `blake3` 重複検出、実行エンジン、JSONL 監査/復元、`doctor`、APFS 容量＆安全 `LaunchAgents` 検査、`AppConfig` 言語設定 |
| `ocu-cli` | `#![forbid(unsafe_code)]` | `clap` CLI、グローバル `--json` 出力、サイズ/期間パーサー、キャンセル初期フォーカス確認モーダル＆RAII `TerminalGuard` を備えた 5 タブ `ratatui` TUI |
| `ocu-gui` | `#![forbid(unsafe_code)]` | 純 Rust GPUI macOS デスクトップアプリ（`Open Clean Up.app`）、7 モジュール、スマートケア中心、Space Lens バブル配置、ネイティブメニューバー、ウィンドウ操作、カスタムアイコン、5 言語 i18n |

---

## ライセンス

以下のいずれかを選択できるデュアルライセンスです：

- **MIT License**
- **Apache License, Version 2.0**
