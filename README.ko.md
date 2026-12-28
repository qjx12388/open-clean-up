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

Rust로 작성된 고성능·안전 최우선 macOS 디스크 정리 **데스크톱 앱(`Open Clean Up.app`)**, CLI 및 인터랙티브 TUI입니다. Darwin APFS 네이티브 시스템 콜(`getattrlistbulk`, `AT_REALDEV`, `F_GETPATH`, `O_RESOLVE_BENEATH`, `AT_NODELETEBUSY`, `RENAME_EXCL`) 위에 직접 구축되어 초당 수백만 엔트리급 스캔 성능을 제공하면서도, 중요한 macOS 시스템 파일·서명된 앱 내부·iCloud 스텁·개인 데이터를 절대 실수로 삭제하지 않도록 설계되었습니다.

> **기본 안전 원칙:** 변경 작업을 수행하는 모든 명령어는 `--apply`를 명시하지 않으면 완전히 읽기 전용인 **드라이런(Dry-Run) 미리보기**로 동작하며(데스크톱 앱과 TUI에서도 항상 취소 기본 포커스 확인 모달이 표시됩니다), 삭제는 기본적으로 **macOS 휴지통**으로 이동합니다(추가 전용 감사 저널 및 `RENAME_EXCL` 기반 `open-clean-up restore`로 안전하게 복원 가능).

---

## 스크린샷

### 데스크톱 앱 (`Open Clean Up.app` — 순수 Rust + GPUI)

| 스마트 케어 허브 (Smart Care) | 정리 및 인스펙터 (Cleanup) |
| :---: | :---: |
| ![GUI Smart Care](docs/screenshots/gui-smart-care-ko.png) | ![GUI Cleanup](docs/screenshots/gui-cleanup.png) |

| 스페이스 렌즈 — 버블 뷰 (Space Lens) | 내 잡동사니 — 대용량 및 오래된 파일 (My Clutter) |
| :---: | :---: |
| ![GUI Space Lens](docs/screenshots/gui-space-lens.png) | ![GUI My Clutter](docs/screenshots/gui-my-clutter.png) |

### CLI 및 인터랙티브 TUI (`open-clean-up`)

| 인터랙티브 TUI — Smart Cleanup | 인터랙티브 TUI — Space Lens |
| :---: | :---: |
| ![TUI Smart Cleanup](docs/screenshots/tui-smart-cleanup.png) | ![TUI Space Lens](docs/screenshots/tui-space-lens.png) |

| 확인 모달 (기본 포커스: 취소) | CLI — `doctor` 및 `scan` |
| :---: | :---: |
| ![TUI Confirm Modal](docs/screenshots/tui-confirm-modal.png) | ![CLI Doctor & Scan](docs/screenshots/cli-doctor-scan.png) |

---

## 주요 기능

- **네이티브 macOS 데스크톱 앱 (`Open Clean Up.app`):**
  - 순수 Rust **GPUI** 데스크톱 UI(`#![forbid(unsafe_code)]`, Electron/WebView 미사용) 및 전용 `AppIcon.icns` 아이콘.
  - **CleanMyMac 스타일의 7개 모듈** 및 단축키 내비게이션: `스마트 케어`(`⌘1`), `정리`(`⌘2`), `성능`(`⌘3`, 안전한 사용자 `LaunchAgents` 조회/전환 및 유지보수), `응용 프로그램`(`⌘4`), `내 잡동사니`(`⌘5`, 정렬 가능한 대용량·오래된 파일 및 4단계 `BLAKE3` 중복 탐색), `스페이스 렌즈`(`⌘6`, 비례 발광 버블 뷰), `복구 및 안전`(`⌘7`).
  - 네이티브 macOS 메뉴 바(`Open Clean Up`, `파일`, `편집`, `보기`, `윈도우`, `도움말`), 표준 단축키(`⌘R` 새로고침, `⌘M` 최소화, `⌃⌘F` 전체 화면, `Esc` 취소), 타이틀바 더블 클릭 확대/복원, Dock 다시 열기 지원.
  - **5개 언어 실시간 전환**(`English`, `简体中文`, `日本語`, `한국어`, `Español`)을 지원하며 `config.toml`에 자동 저장됩니다.
- **스마트 정리 및 45개 선언적 규칙** (4개 카테고리: `SystemUserJunk`, `Developer`, `Browsers`, `Trash` / 4단계 영향도: `Safe`, `Moderate`, `Risky`, `Manual`):
  - **시스템 및 사용자 정크 (10개 규칙):** 서드파티 앱 캐시(`~/Library/Caches/*`, Apple 및 실행 중인 앱 자동 제외), 로그, 크래시 진단 리포트, Apple Mail 캐시 첨부파일(`Mail Downloads`), 24시간 경과 `$TMPDIR` 및 사용자 소유 `/private/tmp` 파일, 손상된 `.plist` 검증, 깨진 `LaunchAgents` 탐지, 그리고 root 권한 선택적 시스템 캐시/로그.
  - **개발자 정리 (27개 규칙, 15개 원자적 `WholeDir` 도구 캐시 포함):** Xcode(`DerivedData`, `DeviceSupport`, `Archives`, `CoreSimulator/Caches`), Homebrew, Cargo(`registry/cache`, `registry/src`, `git/checkouts` — `~/.cargo/bin`과 자격 증명은 절대 건드리지 않음), `npm`, `yarn`, `pnpm`, `bun`, `pip`, `uv`, SwiftPM, CocoaPods, Go(`go-build` 및 읽기 전용 `go/pkg/mod`), Gradle, Maven, JetBrains IDE 캐시. Docker Desktop, OrbStack, Colima, CoreSimulator 디바이스, Ollama, HuggingFace는 `Manual` 정보 전용(용량 표시 및 공식 CLI 정리 안내)으로만 제공하며 절대 직접 `rm -rf`하지 않습니다.
  - **브라우저 캐시 전용 정리 (6개 규칙):** Safari, Chrome, Arc, Edge, Brave, Firefox의 디스크/코드/GPU/ServiceWorker 캐시만 정리하며, 브라우저가 실행 중이면 자동 건너뜁니다.
  - **휴지통 (2개 규칙):** `~/.Trash` 및 마운트된 로컬 쓰기 가능 외장 볼륨의 `.Trashes/<uid>`.
- **앱 완전 제거 및 고아 잔여 파일 탐색기:**
  - 서브프로세스 없이 동작하는 순수 Rust Mach-O `LC_CODE_SIGNATURE` 파서(`CS_CodeDirectory` `identOffset` + `teamOffset`).
  - 설치된 전체 앱 기준으로 `<TeamID>.*` `Group Containers`의 참조 카운트를 계산하여 같은 개발사의 다른 앱이 남아 있으면 공유 컨테이너를 보존합니다.
  - 중첩 헬퍼 번들(`Contents/Library`, `LoginItems`, `Helpers`, `XPCServices`, `PlugIns`, `Frameworks`, `jbr`, JetBrains JCEF 플러그인)을 얕게 인덱싱하고 공유 헬퍼를 참조 카운트하여 오탐 및 타 앱 손상을 방지합니다.
  - `--reset`(앱 번들은 유지하고 캐시·설정만 초기화)을 지원하며, `launchctl bootout`은 `--apply`로 승인된 항목 제거 시에만 호출됩니다.
- **Space-Lens 디스크 분석기 (`analyze`):** Arena 기반 `DirNode`로 실제 APFS 물리 할당 용량(`alloc_bytes`) 집계 및 하드링크 중복 제거, GUI 버블 및 인터랙티브 TUI 드릴다운, 휴지통 이동 스테이징, Finder 표시(`o`) 지원.
- **대용량 및 오래된 파일 Top-K 검색 (`large`):** 제한된 최소 힙(`O(K * threads)` 메모리)으로 수백만 경로를 메모리에 올리지 않고 빠르게 탐색.
- **4단계 중복 파일 탐색기 (`dupes`):** 크기 그룹화 → `F_NOCACHE` 4 KiB 앞뒤 `blake3` → `F_NOCACHE` 128 KiB 전체 `blake3` → APFS 클론 인식 회수 가능 용량 계산. 항상 1개 이상 복사본을 보존하며 동일 inode 하드링크 쌍을 거부(`I11`).
- **감사 저널 및 `RENAME_EXCL` 안전 복원 (`restore`):** 추가 전용 JSONL 트랜잭션 로그(`~/Library/Application Support/open-clean-up/audit/<tx-id>.jsonl`)를 기록하고, Darwin `renameatx_np(..., RENAME_EXCL)`로 기존 파일을 절대 덮어쓰지 않고 원자적으로 복원합니다.
- **APFS 스냅샷 및 현대적 유지보수 (`snapshots`, `maintenance`, `doctor`):** 로컬 Time Machine APFS 스냅샷 조회/정리(`tmutil`), DNS 플러시(`dscacheutil` + `mDNSResponder`), QuickLook 캐시 초기화(`qlmanage`), TCC 프롬프트 없는 SIP/FDA/APFS 진단.
- **5탭 인터랙티브 `ratatui` TUI 및 `--json` CLI:** 백그라운드 스레드 `ScanProgress` 스트리밍 및 `Esc`/`c` 즉시 취소, 취소 기본 포커스 확인 모달, 종료/패닉 시 터미널을 안전하게 복구하는 RAII 가드, 모든 서브커맨드의 깔끔한 `--json` 출력.

---

## 의도적으로 제외한 macOS 구식 미신 기능

현대 macOS의 무결성을 해치거나 역효과를 내는 레거시 클리너 기능은 구현하지 않습니다:

- **`.lproj` 언어 파일 제거 없음** — `.app` 번들 내부 수정은 `_CodeSignature/CodeResources`, 공증, Apple Silicon AMFI/Gatekeeper 코드 서명을 파괴합니다.
- **`lipo` 유니버설 바이너리 슬리밍 없음** — 코드 서명을 무효화하여 `SIGKILL (Code Signature Invalid)` 또는 "앱이 손상되었습니다" 오류를 유발합니다.
- **"RAM 비우기" / `purge` 없음** — macOS는 통합 버퍼 캐시를 동적으로 즉시 회수하므로 강제 `purge`는 오히려 성능을 저하시킵니다.
- **제거된 `periodic` 일/주/월 스크립트 없음** — Apple이 macOS Sequoia 15+에서 공식 폐기·제거했습니다(`launchd`로 대체).
- **브라우저 쿠키·저장된 비밀번호(`Login Data`)·방문 기록·북마크·확장 프로그램·IndexedDB 미접근** — 재생성 가능한 디스크 캐시만 대상으로 합니다.

---

## 보안 및 안전 아키텍처

- **엄격한 `unsafe` 격리:** `ocu-safety`, `ocu-core`, `ocu-cli`, `ocu-gui` 크레이트 루트에 `#![forbid(unsafe_code)]`를 적용하며, 모든 Darwin 시스템 콜과 Foundation FFI는 검증된 소형 `ocu-sys` 크레이트 내부에만 격리됩니다.
- **위조 불가능한 권한 토큰(`DeletionPermit`):** 모든 삭제 엔진은 모든 필드가 비공개인 `DeletionPermit<'a>`만 수락하며, 이 토큰은 12개 불변 조건을 모두 통과한 `SafetyGate::authorize()`를 통해서만 발급됩니다. 원시 `PathBuf`는 삭제 코드에 도달할 수 없습니다.

### 12가지 강제 안전 불변 조건 (`I1`–`I12`)

| ID | 불변 조건 | 강제 메커니즘 |
|---|---|---|
| **I1** | iCloud/FileProvider 스텁 자동 다운로드 방지 | `main()` 최우선으로 `setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, PROCESS, OFF)` 호출 |
| **I2** | 봉인된 시스템 볼륨(SSV) 및 비로컬/읽기 전용 마운트 변경 금지 | `fstatat(AT_REALDEV)`로 SSV와 Data 볼륨 분리, `fstatfs`로 로컬·쓰기 가능·비가상 FS 검증 |
| **I3** | 마운트 경계 이탈 금지 | `entry.real_dev == root.real_dev && entry.st_dev == root.st_dev` 및 `DIR_MNTSTATUS_*` 가지치기 |
| **I4** | 우회 불가능한 불변 `HardDenylist` | 커널 `F_GETPATH` 정규화 + Unicode NFC 및 완전 대소문자 폴딩(`ß`/`STRAẞE`) + 핵심 디렉터리 `(real_dev, ino)` 고정 |
| **I5** | 허용 목록 우선(Allowlist-first) 스코프 | 모든 앵커 루트와 삭제 대상의 `(AllowlistScope, DeleteScope)` 일치 검증, `RelativeNoDotDot`으로 `..` 원천 차단 |
| **I6** | 심볼릭 링크 비추적 및 TOCTOU 면역 | `O_NOFOLLOW_ANY` / `O_RESOLVE_BENEATH`, 삭제 직전 `(real_dev, ino, gen_count, kind)` 재검증, `unlinkat`에 `AT_SYMLINK_NOFOLLOW_ANY \| AT_RESOLVE_BENEATH` 적용 |
| **I7** | 클라우드 동기화 루트 및 데이터리스 파일 보호 | `SF_DATALESS`(`0x40000000`) 차단, `EF_IS_SYNC_ROOT`(`0x4`) 및 `CloudStorage`/`Mobile Documents` 가지치기 |
| **I8** | 보호 BSD 플래그 변경 금지 | `SF_RESTRICTED`, `SF_NOUNLINK`, `SF_FIRMLINK`, `SF_IMMUTABLE`, `UF_IMMUTABLE`, `UF_DATAVAULT` 차단 |
| **I9** | 서명된 번들 내부 무결성 보존 | `.app`/`.framework`/`.appex`/`.xpc`/`.kext`/`.dext`/`.plugin` 내부 경로 차단; 전체 제거는 서드파티 `.app` 루트에서만 허용 |
| **I10** | 실행 중 앱 및 열려 있는 파일 건너뛰기 | `libproc` 프로세스 + 바이너리 plist 번들 ID 대조; 커널 `AT_NODELETEBUSY` + fail-closed `libproc` 열린 FD 검사 |
| **I11** | 하드링크 함정 및 중복 안전 가드 | `(real_dev, ino)` 기준 용량 중복 제거; `AT_UNIQUE`(`nlink == 1`) 가드; 동일 inode 중복 쌍 삭제 금지 |
| **I12** | 휴지통 비다운그레이드 및 덮어쓰기 방지 복원 | `NSFileManager::trashItemAtURL` 실패 시 절대 `unlink`로 폴백하지 않음; `--dry-run` 변경 시스템 콜 0회; `restore`는 `RENAME_EXCL` 사용 |

### 적대적 APFS 및 워크스페이스 테스트 (`T1`–`T11`)

총 **94개의 워크스페이스 테스트**(**27개 GUI 테스트** — 상태 관리, 비영어 로딩 상태 해제, 다국어 모달, 메뉴 바 구조/체크, 격리 워커 실행 포함 — 및 `T1`–`T11` 적대적 APFS 보안 테스트 11개)가 경고 0건으로 모두 통과했습니다.

---

## 성능

Apple Silicon(macOS 27.3.1, 8 P-cores, APFS)에서 Criterion 벤치마크 및 실기 읽기 전용 측정 결과:

| 워크로드 | 측정 결과 | 비고 |
|---|---|---|
| 20,420 엔트리 합성 APFS 픽스처 (`apfs_bench`) | **7.40–9.48 ms** | **초당 2.15M–2.76M 엔트리** (`std::fs` 대비 **4.1×–5.3×** 빠름) |
| `open-clean-up orphans --json` | **0.28 초** | 초기 `7.44 초` 대비 **26.6×** 속도 향상 |
| `open-clean-up analyze ~/Library/Caches --json` | **0.54 초** | 179k 엔트리 (초당 ~342k 엔트리) |
| `open-clean-up scan --tier safe --json` | **2.93 초** | 454k 파일 (CPU의 97.7%가 XNU 커널 시간) |
| `open-clean-up scan --tier all --json` | **4.76 초** | 883k 파일, 357개 후보 (CPU의 97.7%가 XNU 커널 시간) |
| `blake3` 8 KiB 부분 해시 vs 1 MiB 전체 해시 | **4.39 µs vs 546.98 µs** | 부분 사전 필터링 **125×** 빠름 |

---

## 설치 방법

### 1. macOS 데스크톱 앱 (`Open Clean Up.app` — GitHub Release `v0.1.0`)

[`v0.1.0` Release](https://github.com/qjx12388/open-clean-up/releases/tag/v0.1.0)에서 아키텍처에 맞는 앱 압축 파일을 다운로드하세요:

- **Apple Silicon (`arm64`):** `Open-Clean-Up-0.1.0-aarch64-apple-darwin.app.zip`
- **Intel (`x86_64`):** `Open-Clean-Up-0.1.0-x86_64-apple-darwin.app.zip`
- **Universal (`arm64` + `x86_64`):** `Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip`
- **체크섬:** `SHA256SUMS.txt`

```bash
# 예: Universal 데스크톱 앱 다운로드 및 SHA-256 무결성 검증
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

ditto -x -k Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip /Applications
open -a "/Applications/Open Clean Up.app"
```

> **참고:** 릴리스 `.app` 번들은 ad-hoc 서명되어 있습니다(Apple Developer 공증 미적용). 처음 실행 시 Gatekeeper 경고가 표시되면 앱을 우클릭→**열기**를 선택하거나 `xattr -dr com.apple.quarantine "/Applications/Open Clean Up.app"` 명령을 실행하세요.

### 2. macOS CLI 및 TUI (`open-clean-up` — GitHub Release `v0.1.0`)

- **Apple Silicon (`arm64`):** `open-clean-up-0.1.0-aarch64-apple-darwin.tar.gz`
- **Intel (`x86_64`):** `open-clean-up-0.1.0-x86_64-apple-darwin.tar.gz`
- **Universal (`arm64` + `x86_64`):** `open-clean-up-0.1.0-universal-apple-darwin.tar.gz`
- **체크섬:** `SHA256SUMS.txt`

```bash
# 예: Universal CLI 바이너리 다운로드 및 SHA-256 무결성 검증
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/open-clean-up-0.1.0-universal-apple-darwin.tar.gz
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

tar -xzf open-clean-up-0.1.0-universal-apple-darwin.tar.gz
install -m 755 open-clean-up /usr/local/bin/open-clean-up
open-clean-up --version
```

### 3. Cargo (`git`)로 CLI 설치

```bash
cargo install --git https://github.com/qjx12388/open-clean-up.git ocu-cli
```

### 4. 소스에서 직접 빌드

macOS, Xcode Command Line Tools, Rust 2024 edition(`rustc >= 1.99`)이 필요합니다:

```bash
git clone https://github.com/qjx12388/open-clean-up.git
cd open-clean-up

# CLI 및 TUI 빌드
cargo build --release
./target/release/open-clean-up doctor

# 데스크톱 앱 빌드, 패키징 및 ad-hoc 서명
./scripts/package-app.sh /Applications
codesign --force --deep --sign - "/Applications/Open Clean Up.app"
open -a "/Applications/Open Clean Up.app"
```

---

## 사용 예시

```bash
# TTY에서 5탭 인터랙티브 ratatui TUI 실행
open-clean-up

# 읽기 전용 호스트·SIP/FDA·커널 기능·APFS 진단
open-clean-up doctor
open-clean-up doctor --json

# 읽기 전용 스캔 미리보기
open-clean-up scan --tier safe
open-clean-up scan --tier all --category dev --include-manual --json

# Safe 등급 정리 (기본값 dry-run; --apply로 휴지통 이동)
open-clean-up clean --tier safe
open-clean-up clean --tier safe --apply
open-clean-up clean --tier moderate --category dev --rule homebrew-cache --apply --yes

# 앱 및 비공유 잔여 파일 제거 미리보기/실행 (--reset은 앱 유지, 캐시/설정만 초기화)
open-clean-up uninstall "ExampleApp"
open-clean-up uninstall "com.example.app" --reset --apply
open-clean-up uninstall "/Applications/ExampleApp.app" --apply

# 이미 삭제된 앱의 고아 잔여 파일 탐색 (Risky 등급, 기본값 dry-run)
open-clean-up orphans
open-clean-up orphans --apply

# Space Lens 디스크 분석기
open-clean-up analyze ~/Library/Caches
open-clean-up analyze ~/Library/Caches --json

# 대용량·오래된 파일 Top-K 검색
open-clean-up large ~/Downloads --min-size 100M --older-than 90d --limit 50

# 4단계 바이트 동일 중복 파일 검색 (읽기 전용; 최소 1개 복사본 항상 유지)
open-clean-up dupes ~/Downloads --min-size 1M

# 감사 트랜잭션 조회 및 RENAME_EXCL 안전 복원
open-clean-up restore --list
open-clean-up restore <tx-id> --dry-run
open-clean-up restore <tx-id>

# 로컬 APFS Time Machine 스냅샷 조회 및 정리
open-clean-up snapshots list
open-clean-up snapshots thin --bytes 10G --urgency 2
open-clean-up snapshots thin --bytes 10G --urgency 2 --apply

# 현대적 macOS 유지보수 작업 (--apply 없으면 명령어 미리보기만 출력)
open-clean-up maintenance
open-clean-up maintenance flush-dns --apply
open-clean-up maintenance reset-quicklook --apply
```

### 설정 파일 (`~/.config/open-clean-up/config.toml`)

`protect_paths`는 엄격한 **추가 전용(append-only)**으로 동작하며, 내장된 불변 `HardDenylist`에 보호 경로를 덧붙일 뿐 기본 시스템/사용자 보호를 약화시킬 수 없습니다.

```toml
# 선택 사항: 데스크톱 앱 UI 언어 ("en", "zh-CN", "ja", "ko", "es")
language = "ko"

# 스캔 및 삭제에서 영구 제외할 추가 보호 경로 (추가 전용)
protect_paths = [
  "~/Library/Caches/com.example.important-cache",
  "/Users/demo/Projects/archive",
]

# 항상 제외할 선언적 규칙 ID
exclude_rules = [
  "maven-repo",
  "xcode-archives",
]

# `open-clean-up large` 기본 임계값
default_min_large_mb = 100
default_old_days = 90

# 선택 사항: 감사 및 복원 저널 디렉터리 재정의
# audit_dir = "~/Library/Application Support/open-clean-up/audit"
```

---

## 아키텍처

| 크레이트 | `unsafe` 정책 | 역할 |
|---|---|---|
| `ocu-sys` | 격리된 Darwin FFI 전용 (`#![deny(unsafe_op_in_unsafe_fn)]`) | `getattrlistbulk`, `getattrlistat`, `openat`/`unlinkat`(`O_RESOLVE_BENEATH`, `AT_REALDEV`, `AT_NODELETEBUSY`, `AT_UNIQUE`), `F_GETPATH`, `setiopolicy_np`, `libproc`, `NSFileManager::trashItemAtURL`, `renameatx_np(RENAME_EXCL)`, APFS 스냅샷 |
| `ocu-safety` | `#![forbid(unsafe_code)]` | 불변 `HardDenylist`, NFC+케이스 폴딩 정규화, `VerifiedRootDir`, 서명 번들/실행 프로세스 가드, 위조 불가 `DeletionPermit<'a>`, `SafetyGate`, `T1`–`T11` 적대적 테스트 |
| `ocu-core` | `#![forbid(unsafe_code)]` | 병렬 APFS 스캐너, 45개 선언적 규칙(`WholeDir` + `ChildrenOf`), Mach-O 앱/헬퍼 인덱서 및 고아 파일 탐지, Space-Lens Arena 분석기, Top-K 힙, 4단계 `blake3` 중복 탐색기, 실행기, JSONL 감사/복원, `doctor`, APFS 용량 및 안전 `LaunchAgents` 검사, `AppConfig` 언어 설정 |
| `ocu-cli` | `#![forbid(unsafe_code)]` | `clap` CLI, 전역 `--json` 출력, 크기/기간 파서, 취소 기본 확인 모달 및 RAII `TerminalGuard`를 갖춘 5탭 `ratatui` TUI |
| `ocu-gui` | `#![forbid(unsafe_code)]` | 순수 Rust GPUI macOS 데스크톱 앱(`Open Clean Up.app`), 7개 모듈, 스마트 케어 허브, Space Lens 버블 레이아웃, 네이티브 메뉴 바, 창 제어, 전용 아이콘 및 5개 언어 i18n |

---

## 라이선스

다음 두 라이선스 중 하나를 선택할 수 있는 듀얼 라이선스입니다:

- **MIT License**
- **Apache License, Version 2.0**
