//! Compile-time exhaustive 5-language localization (`en`, `zh-CN`, `ja`, `ko`, `es`)
//! matching the repository's five README languages.
//!
//! Zero external dependencies: every UI string table is a `const Strings` struct so Rust
//! enforces 100% key coverage across all five locales at compile time.

use crate::app::LaunchAgentFilter;
use crate::state::{
    AppsFilter, AppsSubTab, ClutterSubTab, LargeSortOrder, NavSection, SmartCategoryFilter,
    SpaceViewMode, format_age, format_count,
};
use ocu_core::apps::FootprintKind;
use ocu_core::executor::ExecutionMode;
use ocu_core::maintenance::MaintenanceAction;
use ocu_core::monitor::{AlertSeverity, LogEventKind, ProcessAnomalyKind, RecommendationId};
use ocu_core::rules::RuleCategory;
use ocu_safety::SafetyTier;
use std::time::{SystemTime, UNIX_EPOCH};

/// Supported UI locales (`en`, `zh-CN`, `ja`, `ko`, `es`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    En,
    ZhCn,
    Ja,
    Ko,
    Es,
}

impl Locale {
    pub const ALL: &'static [Self] = &[Self::En, Self::ZhCn, Self::Ja, Self::Ko, Self::Es];

    /// Canonical BCP-47 language code stored in `config.toml`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhCn => "zh-CN",
            Self::Ja => "ja",
            Self::Ko => "ko",
            Self::Es => "es",
        }
    }

    /// Endonym displayed in the macOS `Language` submenu.
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::ZhCn => "简体中文",
            Self::Ja => "日本語",
            Self::Ko => "한국어",
            Self::Es => "Español",
        }
    }

    /// Compact pill label shown in the sidebar footer language switcher.
    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::ZhCn => "中文",
            Self::Ja => "日本語",
            Self::Ko => "한국어",
            Self::Es => "ES",
        }
    }

    /// Cycle through all five supported languages in menu order.
    pub const fn next(self) -> Self {
        match self {
            Self::En => Self::ZhCn,
            Self::ZhCn => Self::Ja,
            Self::Ja => Self::Ko,
            Self::Ko => Self::Es,
            Self::Es => Self::En,
        }
    }

    /// Parse a BCP-47 or POSIX locale tag (e.g. `"zh_CN.UTF-8"`, `"zh-Hans-CN"`, `"es-419"`).
    pub fn from_code(raw: &str) -> Option<Self> {
        let base = raw
            .trim()
            .split('.')
            .next()
            .unwrap_or("")
            .split('@')
            .next()
            .unwrap_or("")
            .replace('_', "-")
            .to_ascii_lowercase();

        if base.is_empty() {
            return None;
        }
        if base == "en" || base.starts_with("en-") {
            Some(Self::En)
        } else if base == "zh" || base.starts_with("zh-") {
            Some(Self::ZhCn)
        } else if base == "ja" || base.starts_with("ja-") {
            Some(Self::Ja)
        } else if base == "ko" || base.starts_with("ko-") {
            Some(Self::Ko)
        } else if base == "es" || base.starts_with("es-") {
            Some(Self::Es)
        } else {
            None
        }
    }

    /// Detect the user's preferred locale from `OCU_LANG`, OS locale hint, or standard env vars.
    pub fn detect_system() -> Self {
        if let Ok(val) = std::env::var("OCU_LANG")
            && let Some(loc) = Self::from_code(&val)
        {
            return loc;
        }
        if let Some(hint) = ocu_sys::fs_ops::user_locale_hint()
            && let Some(loc) = Self::from_code(&hint)
        {
            return loc;
        }
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var)
                && let Some(loc) = Self::from_code(&val)
            {
                return loc;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(loc) = detect_macos_apple_languages() {
                return loc;
            }
        }
        Self::En
    }

    /// Static localized string table for this locale.
    pub const fn t(self) -> &'static Strings {
        match self {
            Self::En => &EN,
            Self::ZhCn => &ZH_CN,
            Self::Ja => &JA,
            Self::Ko => &KO,
            Self::Es => &ES,
        }
    }

    // =========================================================================
    // Enum label & description helpers
    // =========================================================================

    pub const fn nav_label(self, section: NavSection) -> &'static str {
        let t = self.t();
        match section {
            NavSection::SmartCare => t.nav_smart_care,
            NavSection::Cleanup => t.nav_cleanup,
            NavSection::Performance => t.nav_performance,
            NavSection::Applications => t.nav_applications,
            NavSection::MyClutter => t.nav_my_clutter,
            NavSection::SpaceLens => t.nav_space_lens,
            NavSection::RestoreSafety => t.nav_restore_safety,
        }
    }

    pub const fn nav_description(self, section: NavSection) -> &'static str {
        let t = self.t();
        match section {
            NavSection::SmartCare => t.desc_smart_care,
            NavSection::Cleanup => t.desc_cleanup,
            NavSection::Performance => t.desc_performance,
            NavSection::Applications => t.desc_applications,
            NavSection::MyClutter => t.desc_my_clutter,
            NavSection::SpaceLens => t.desc_space_lens,
            NavSection::RestoreSafety => t.desc_restore_safety,
        }
    }

    pub const fn apps_sub_tab(self, tab: AppsSubTab) -> &'static str {
        let t = self.t();
        match tab {
            AppsSubTab::InstalledApps => t.apps_tab_installed,
            AppsSubTab::Orphans => t.apps_tab_orphans,
        }
    }

    pub const fn apps_filter(self, flt: AppsFilter) -> &'static str {
        let t = self.t();
        match flt {
            AppsFilter::All => t.common_all,
            AppsFilter::User => t.apps_filter_user,
            AppsFilter::Running => t.apps_filter_running,
            AppsFilter::System => t.apps_filter_system,
        }
    }

    pub const fn clutter_sub_tab(self, tab: ClutterSubTab) -> &'static str {
        let t = self.t();
        match tab {
            ClutterSubTab::LargeFiles => t.clutter_tab_large,
            ClutterSubTab::Duplicates => t.clutter_tab_dupes,
        }
    }

    pub const fn large_sort(self, ord: LargeSortOrder) -> &'static str {
        let t = self.t();
        match ord {
            LargeSortOrder::LargestFirst => t.clutter_sort_largest,
            LargeSortOrder::OldestFirst => t.clutter_sort_oldest,
        }
    }

    pub const fn space_view_mode(self, mode: SpaceViewMode) -> &'static str {
        let t = self.t();
        match mode {
            SpaceViewMode::Split => t.space_mode_split,
            SpaceViewMode::Bubbles => t.space_mode_bubbles,
            SpaceViewMode::List => t.space_mode_list,
        }
    }

    pub const fn smart_category(self, cat: SmartCategoryFilter) -> &'static str {
        let t = self.t();
        match cat {
            SmartCategoryFilter::All => t.common_all,
            SmartCategoryFilter::SystemUserJunk => t.cat_system_user,
            SmartCategoryFilter::Developer => t.cat_developer,
            SmartCategoryFilter::Browsers => t.cat_browsers,
            SmartCategoryFilter::Trash => t.cat_trash,
        }
    }

    pub const fn rule_category(self, cat: RuleCategory) -> &'static str {
        let t = self.t();
        match cat {
            RuleCategory::SystemUserJunk => t.cat_system_user,
            RuleCategory::Developer => t.cat_developer,
            RuleCategory::Browsers => t.cat_browsers,
            RuleCategory::Trash => t.cat_trash,
        }
    }

    pub const fn launch_agent_filter(self, flt: LaunchAgentFilter) -> &'static str {
        let t = self.t();
        match flt {
            LaunchAgentFilter::All => t.common_all,
            LaunchAgentFilter::User => t.perf_filter_user,
            LaunchAgentFilter::System => t.perf_filter_system,
        }
    }

    pub const fn tier_badge(self, tier: SafetyTier) -> &'static str {
        let t = self.t();
        match tier {
            SafetyTier::Safe => t.tier_safe,
            SafetyTier::Moderate => t.tier_mod,
            SafetyTier::Risky => t.tier_risky,
            SafetyTier::Manual => t.tier_info,
            SafetyTier::Blocked => t.tier_block,
        }
    }

    pub const fn mode_display(self, mode: ExecutionMode) -> &'static str {
        let t = self.t();
        match mode {
            ExecutionMode::DryRun => t.mode_dry_run,
            ExecutionMode::Trash => t.mode_trash,
            ExecutionMode::Permanent => t.mode_permanent,
        }
    }

    pub const fn mode_badge_trash(self, mode: ExecutionMode) -> &'static str {
        let t = self.t();
        match mode {
            ExecutionMode::DryRun => t.badge_dry_run,
            ExecutionMode::Trash => t.badge_trash,
            ExecutionMode::Permanent => t.badge_permanent,
        }
    }

    pub const fn root_label(self, key: RootKey) -> &'static str {
        let t = self.t();
        match key {
            RootKey::Downloads => t.root_downloads,
            RootKey::Caches => t.root_caches,
            RootKey::Developer => t.root_developer,
            RootKey::Home => t.root_home,
        }
    }

    pub const fn maintenance_title(self, action: MaintenanceAction) -> &'static str {
        let t = self.t();
        match action {
            MaintenanceAction::ThinSnapshots { .. } => t.perf_task_thin_title,
            MaintenanceAction::FlushDns => t.perf_task_dns_title,
            MaintenanceAction::ResetQuickLook => t.perf_task_ql_title,
        }
    }

    pub const fn maintenance_desc(self, action: MaintenanceAction) -> &'static str {
        let t = self.t();
        match action {
            MaintenanceAction::ThinSnapshots { .. } => t.perf_task_thin_desc,
            MaintenanceAction::FlushDns => t.perf_task_dns_desc,
            MaintenanceAction::ResetQuickLook => t.perf_task_ql_desc,
        }
    }

    pub const fn footprint_kind(self, kind: FootprintKind) -> &'static str {
        match (self, kind) {
            (Self::ZhCn, FootprintKind::AppBundle) => "应用本体",
            (Self::ZhCn, FootprintKind::ApplicationSupport) => "应用支持数据",
            (Self::ZhCn, FootprintKind::Caches) => "缓存",
            (Self::ZhCn, FootprintKind::Preferences) => "偏好设置",
            (Self::ZhCn, FootprintKind::PreferencesByHost) => "主机偏好设置",
            (Self::ZhCn, FootprintKind::SavedApplicationState) => "已保存状态",
            (Self::ZhCn, FootprintKind::Containers) => "沙盒容器",
            (Self::ZhCn, FootprintKind::GroupContainers) => "共享组容器",
            (Self::ZhCn, FootprintKind::ApplicationScripts) => "应用脚本",
            (Self::ZhCn, FootprintKind::HttpStorages) => "HTTP 存储",
            (Self::ZhCn, FootprintKind::WebKit) => "WebKit 数据",
            (Self::ZhCn, FootprintKind::Cookies) => "Cookies",
            (Self::ZhCn, FootprintKind::Logs) => "日志",
            (Self::ZhCn, FootprintKind::LaunchAgents) => "LaunchAgents",
            (Self::ZhCn, FootprintKind::LaunchDaemons) => "LaunchDaemons",
            (Self::ZhCn, FootprintKind::PrivilegedHelperTools) => "特权辅助工具",
            (Self::ZhCn, FootprintKind::Receipts) => "安装收据",

            (Self::Ja, FootprintKind::AppBundle) => "アプリ本体",
            (Self::Ja, FootprintKind::ApplicationSupport) => "Application Support",
            (Self::Ja, FootprintKind::Caches) => "キャッシュ",
            (Self::Ja, FootprintKind::Preferences) => "環境設定",
            (Self::Ja, FootprintKind::PreferencesByHost) => "ホスト別設定",
            (Self::Ja, FootprintKind::SavedApplicationState) => "保存済み状態",
            (Self::Ja, FootprintKind::Containers) => "コンテナ",
            (Self::Ja, FootprintKind::GroupContainers) => "グループコンテナ",
            (Self::Ja, FootprintKind::ApplicationScripts) => "アプリスクリプト",
            (Self::Ja, FootprintKind::HttpStorages) => "HTTP ストレージ",
            (Self::Ja, FootprintKind::WebKit) => "WebKit",
            (Self::Ja, FootprintKind::Cookies) => "Cookies",
            (Self::Ja, FootprintKind::Logs) => "ログ",
            (Self::Ja, FootprintKind::LaunchAgents) => "LaunchAgents",
            (Self::Ja, FootprintKind::LaunchDaemons) => "LaunchDaemons",
            (Self::Ja, FootprintKind::PrivilegedHelperTools) => "特権ヘルパー",
            (Self::Ja, FootprintKind::Receipts) => "レシート",

            (Self::Ko, FootprintKind::AppBundle) => "앱 번들",
            (Self::Ko, FootprintKind::ApplicationSupport) => "앱 지원 데이터",
            (Self::Ko, FootprintKind::Caches) => "캐시",
            (Self::Ko, FootprintKind::Preferences) => "환경설정",
            (Self::Ko, FootprintKind::PreferencesByHost) => "호스트별 설정",
            (Self::Ko, FootprintKind::SavedApplicationState) => "저장된 상태",
            (Self::Ko, FootprintKind::Containers) => "컨테이너",
            (Self::Ko, FootprintKind::GroupContainers) => "그룹 컨테이너",
            (Self::Ko, FootprintKind::ApplicationScripts) => "앱 스크립트",
            (Self::Ko, FootprintKind::HttpStorages) => "HTTP 저장소",
            (Self::Ko, FootprintKind::WebKit) => "WebKit",
            (Self::Ko, FootprintKind::Cookies) => "Cookies",
            (Self::Ko, FootprintKind::Logs) => "로그",
            (Self::Ko, FootprintKind::LaunchAgents) => "LaunchAgents",
            (Self::Ko, FootprintKind::LaunchDaemons) => "LaunchDaemons",
            (Self::Ko, FootprintKind::PrivilegedHelperTools) => "권한 도우미",
            (Self::Ko, FootprintKind::Receipts) => "설치 영수증",

            (Self::Es, FootprintKind::AppBundle) => "Paquete de app",
            (Self::Es, FootprintKind::ApplicationSupport) => "Soporte de apps",
            (Self::Es, FootprintKind::Caches) => "Cachés",
            (Self::Es, FootprintKind::Preferences) => "Preferencias",
            (Self::Es, FootprintKind::PreferencesByHost) => "Preferencias/ByHost",
            (Self::Es, FootprintKind::SavedApplicationState) => "Estado guardado",
            (Self::Es, FootprintKind::Containers) => "Contenedores",
            (Self::Es, FootprintKind::GroupContainers) => "Contenedores de grupo",
            (Self::Es, FootprintKind::ApplicationScripts) => "Scripts de app",
            (Self::Es, FootprintKind::HttpStorages) => "Almacén HTTP",
            (Self::Es, FootprintKind::WebKit) => "WebKit",
            (Self::Es, FootprintKind::Cookies) => "Cookies",
            (Self::Es, FootprintKind::Logs) => "Registros",
            (Self::Es, FootprintKind::LaunchAgents) => "LaunchAgents",
            (Self::Es, FootprintKind::LaunchDaemons) => "LaunchDaemons",
            (Self::Es, FootprintKind::PrivilegedHelperTools) => "Auxiliares privilegiados",
            (Self::Es, FootprintKind::Receipts) => "Recibos",

            (Self::En, FootprintKind::AppBundle) => "App Bundle",
            (Self::En, FootprintKind::ApplicationSupport) => "Application Support",
            (Self::En, FootprintKind::Caches) => "Caches",
            (Self::En, FootprintKind::Preferences) => "Preferences",
            (Self::En, FootprintKind::PreferencesByHost) => "Preferences/ByHost",
            (Self::En, FootprintKind::SavedApplicationState) => "Saved State",
            (Self::En, FootprintKind::Containers) => "Containers",
            (Self::En, FootprintKind::GroupContainers) => "Group Containers",
            (Self::En, FootprintKind::ApplicationScripts) => "Application Scripts",
            (Self::En, FootprintKind::HttpStorages) => "HTTPStorages",
            (Self::En, FootprintKind::WebKit) => "WebKit",
            (Self::En, FootprintKind::Cookies) => "Cookies",
            (Self::En, FootprintKind::Logs) => "Logs",
            (Self::En, FootprintKind::LaunchAgents) => "LaunchAgents",
            (Self::En, FootprintKind::LaunchDaemons) => "LaunchDaemons",
            (Self::En, FootprintKind::PrivilegedHelperTools) => "PrivilegedHelperTools",
            (Self::En, FootprintKind::Receipts) => "Receipts",
        }
    }

    /// Translate known `ocu-core` rule names while falling back cleanly for unknown IDs.
    pub fn rule_name<'a>(self, rule_id: &str, fallback: &'a str) -> &'a str {
        if self == Self::En {
            return fallback;
        }
        match (self, rule_id) {
            // zh-CN
            (Self::ZhCn, "user-app-caches") => "用户应用缓存",
            (Self::ZhCn, "user-app-logs") => "用户应用日志",
            (Self::ZhCn, "user-diagnostic-reports") => "用户崩溃与诊断报告",
            (Self::ZhCn, "mail-downloads") => "Apple 邮件缓存附件",
            (Self::ZhCn, "darwin-user-temp") => "用户临时文件 ($TMPDIR)",
            (Self::ZhCn, "system-tmp-user-files") => "/private/tmp 中过期用户文件",
            (Self::ZhCn, "broken-plists") => "损坏的偏好设置 (.plist)",
            (Self::ZhCn, "dangling-launch-agents") => "失效的用户 LaunchAgents",
            (Self::ZhCn, "system-caches") => "系统级缓存 (/Library/Caches)",
            (Self::ZhCn, "system-logs") => "系统级日志 (/Library/Logs)",
            (Self::ZhCn, "xcode-derived-data") => "Xcode DerivedData",
            (Self::ZhCn, "xcode-device-support") => "Xcode 设备调试符号",
            (Self::ZhCn, "xcode-archives") => "Xcode 归档 (Archives)",
            (Self::ZhCn, "core-simulator-caches") => "CoreSimulator 缓存",
            (Self::ZhCn, "core-simulator-devices") => "CoreSimulator 设备（手动）",
            (Self::ZhCn, "homebrew-cache") => "Homebrew 下载缓存",
            (Self::ZhCn, "cargo-registry-cache") => "Cargo 注册表缓存",
            (Self::ZhCn, "cargo-registry-src") => "Cargo 解压源码缓存",
            (Self::ZhCn, "cargo-git-checkouts") => "Cargo Git 检出缓存",
            (Self::ZhCn, "npm-cache") => "npm 缓存",
            (Self::ZhCn, "yarn-cache") => "Yarn 缓存",
            (Self::ZhCn, "pnpm-store") => "pnpm 存储",
            (Self::ZhCn, "bun-cache") => "Bun 安装缓存",
            (Self::ZhCn, "pip-cache") => "Python pip 缓存",
            (Self::ZhCn, "uv-cache") => "Python uv 缓存",
            (Self::ZhCn, "swiftpm-cache") => "SwiftPM 缓存",
            (Self::ZhCn, "cocoapods-cache") => "CocoaPods 缓存",
            (Self::ZhCn, "go-build-cache") => "Go 构建缓存",
            (Self::ZhCn, "go-mod-cache") => "Go 模块缓存",
            (Self::ZhCn, "gradle-caches") => "Gradle 构建缓存",
            (Self::ZhCn, "maven-repo") => "Maven 本地仓库",
            (Self::ZhCn, "jetbrains-caches") => "JetBrains IDE 缓存",
            (Self::ZhCn, "docker-desktop-data") => "Docker Desktop 数据（手动）",
            (Self::ZhCn, "orbstack-data") => "OrbStack 数据（手动）",
            (Self::ZhCn, "colima-data") => "Colima 虚拟机数据（手动）",
            (Self::ZhCn, "ollama-models") => "Ollama 本地模型（手动）",
            (Self::ZhCn, "huggingface-cache") => "HuggingFace 缓存（手动）",
            (Self::ZhCn, "safari-cache") => "Safari 浏览器缓存",
            (Self::ZhCn, "chrome-cache") => "Google Chrome 缓存",
            (Self::ZhCn, "arc-cache") => "Arc 浏览器缓存",
            (Self::ZhCn, "edge-cache") => "Microsoft Edge 缓存",
            (Self::ZhCn, "brave-cache") => "Brave 浏览器缓存",
            (Self::ZhCn, "firefox-cache") => "Firefox 缓存",
            (Self::ZhCn, "user-trash") => "用户废纸篓 (~/.Trash)",
            (Self::ZhCn, "volume-trashes") => "外接宗卷废纸篓",
            (Self::ZhCn, "xdg-user-caches") => "用户应用缓存 ($XDG_CACHE_HOME)",
            (Self::ZhCn, "linux-thumbnails") => "缩略图缓存",
            (Self::ZhCn, "linux-tmp-stale") => "/tmp 过期临时文件",
            (Self::ZhCn, "linux-var-tmp-stale") => "/var/tmp 过期临时文件",
            (Self::ZhCn, "linux-trash") => "FreeDesktop 回收站",
            (Self::ZhCn, "chrome-cache-linux" | "chrome-cache-win") => "Google Chrome 缓存",
            (Self::ZhCn, "chromium-cache-linux") => "Chromium 缓存",
            (Self::ZhCn, "brave-cache-linux" | "brave-cache-win") => "Brave 浏览器缓存",
            (Self::ZhCn, "edge-cache-linux" | "edge-cache-win") => "Microsoft Edge 缓存",
            (Self::ZhCn, "firefox-cache-linux" | "firefox-cache-win") => "Firefox 缓存",
            (Self::ZhCn, "pnpm-cache") => "pnpm 缓存",
            (Self::ZhCn, "gradle-cache") => "Gradle 缓存",
            (Self::ZhCn, "ccache-linux") => "ccache / sccache 编译缓存",
            (Self::ZhCn, "manual-apt-cache") => "APT 包缓存（手动）",
            (Self::ZhCn, "manual-docker-linux" | "manual-docker-win") => "Docker 数据（手动）",
            (Self::ZhCn, "manual-journald") => "systemd 日志（手动）",
            (Self::ZhCn, "win-user-temp") => "用户临时文件 (%LOCALAPPDATA%\\Temp)",
            (Self::ZhCn, "win-system-temp") => "系统临时文件 (%SystemRoot%\\Temp)",
            (Self::ZhCn, "win-crash-dumps") => "Windows 崩溃转储",
            (Self::ZhCn, "win-d3d-cache") => "Direct3D 着色器缓存",
            (Self::ZhCn, "npm-cache-win") => "npm 缓存",
            (Self::ZhCn, "pip-cache-win") => "pip 下载缓存",
            (Self::ZhCn, "uv-cache-win") => "uv 包缓存",
            (Self::ZhCn, "nuget-cache-win") => "NuGet HTTP 缓存",
            (Self::ZhCn, "jetbrains-caches-win") => "JetBrains IDE 缓存",
            (Self::ZhCn, "manual-win-update") => "Windows 更新下载缓存（手动）",
            (Self::ZhCn, "manual-win-wer") => "Windows 错误报告归档（手动）",

            // ja
            (Self::Ja, "user-app-caches") => "ユーザーアプリキャッシュ",
            (Self::Ja, "user-app-logs") => "ユーザーアプリログ",
            (Self::Ja, "user-diagnostic-reports") => "クラッシュ・診断レポート",
            (Self::Ja, "mail-downloads") => "Apple メール添付キャッシュ",
            (Self::Ja, "darwin-user-temp") => "ユーザー一時ファイル ($TMPDIR)",
            (Self::Ja, "system-tmp-user-files") => "/private/tmp の古いファイル",
            (Self::Ja, "broken-plists") => "破損した環境設定 (.plist)",
            (Self::Ja, "dangling-launch-agents") => "参照切れの LaunchAgents",
            (Self::Ja, "system-caches") => "システムキャッシュ (/Library/Caches)",
            (Self::Ja, "system-logs") => "システムログ (/Library/Logs)",
            (Self::Ja, "xcode-derived-data") => "Xcode DerivedData",
            (Self::Ja, "xcode-device-support") => "Xcode DeviceSupport シンボル",
            (Self::Ja, "xcode-archives") => "Xcode アーカイブ",
            (Self::Ja, "core-simulator-caches") => "CoreSimulator キャッシュ",
            (Self::Ja, "core-simulator-devices") => "CoreSimulator デバイス（手動）",
            (Self::Ja, "homebrew-cache") => "Homebrew ダウンロードキャッシュ",
            (Self::Ja, "cargo-registry-cache") => "Cargo レジストリキャッシュ",
            (Self::Ja, "cargo-registry-src") => "Cargo 展開済みソース",
            (Self::Ja, "cargo-git-checkouts") => "Cargo Git チェックアウト",
            (Self::Ja, "npm-cache") => "npm キャッシュ",
            (Self::Ja, "yarn-cache") => "Yarn キャッシュ",
            (Self::Ja, "pnpm-store") => "pnpm ストア",
            (Self::Ja, "bun-cache") => "Bun インストールキャッシュ",
            (Self::Ja, "pip-cache") => "Python pip キャッシュ",
            (Self::Ja, "uv-cache") => "Python uv キャッシュ",
            (Self::Ja, "swiftpm-cache") => "SwiftPM キャッシュ",
            (Self::Ja, "cocoapods-cache") => "CocoaPods キャッシュ",
            (Self::Ja, "go-build-cache") => "Go ビルドキャッシュ",
            (Self::Ja, "go-mod-cache") => "Go モジュールキャッシュ",
            (Self::Ja, "gradle-caches") => "Gradle ビルドキャッシュ",
            (Self::Ja, "maven-repo") => "Maven ローカルリポジトリ",
            (Self::Ja, "jetbrains-caches") => "JetBrains IDE キャッシュ",
            (Self::Ja, "docker-desktop-data") => "Docker Desktop データ（手動）",
            (Self::Ja, "orbstack-data") => "OrbStack データ（手動）",
            (Self::Ja, "colima-data") => "Colima VM データ（手動）",
            (Self::Ja, "ollama-models") => "Ollama ローカルモデル（手動）",
            (Self::Ja, "huggingface-cache") => "HuggingFace キャッシュ（手動）",
            (Self::Ja, "safari-cache") => "Safari キャッシュ",
            (Self::Ja, "chrome-cache") => "Google Chrome キャッシュ",
            (Self::Ja, "arc-cache") => "Arc キャッシュ",
            (Self::Ja, "edge-cache") => "Microsoft Edge キャッシュ",
            (Self::Ja, "brave-cache") => "Brave キャッシュ",
            (Self::Ja, "firefox-cache") => "Firefox キャッシュ",
            (Self::Ja, "user-trash") => "ゴミ箱 (~/.Trash)",
            (Self::Ja, "volume-trashes") => "外付けボリュームのゴミ箱",
            (Self::Ja, "xdg-user-caches") => "ユーザーキャッシュ ($XDG_CACHE_HOME)",
            (Self::Ja, "linux-thumbnails") => "サムネイルキャッシュ",
            (Self::Ja, "linux-tmp-stale") => "/tmp の古い一時ファイル",
            (Self::Ja, "linux-var-tmp-stale") => "/var/tmp の古い一時ファイル",
            (Self::Ja, "linux-trash") => "FreeDesktop ゴミ箱",
            (Self::Ja, "chrome-cache-linux" | "chrome-cache-win") => "Google Chrome キャッシュ",
            (Self::Ja, "chromium-cache-linux") => "Chromium キャッシュ",
            (Self::Ja, "brave-cache-linux" | "brave-cache-win") => "Brave キャッシュ",
            (Self::Ja, "edge-cache-linux" | "edge-cache-win") => "Microsoft Edge キャッシュ",
            (Self::Ja, "firefox-cache-linux" | "firefox-cache-win") => "Firefox キャッシュ",
            (Self::Ja, "pnpm-cache") => "pnpm キャッシュ",
            (Self::Ja, "gradle-cache") => "Gradle キャッシュ",
            (Self::Ja, "ccache-linux") => "ccache / sccache キャッシュ",
            (Self::Ja, "manual-apt-cache") => "APT パッケージキャッシュ（手動）",
            (Self::Ja, "manual-docker-linux" | "manual-docker-win") => "Docker データ（手動）",
            (Self::Ja, "manual-journald") => "systemd ジャーナル（手動）",
            (Self::Ja, "win-user-temp") => "ユーザー一時ファイル (%LOCALAPPDATA%\\Temp)",
            (Self::Ja, "win-system-temp") => "システム一時ファイル (%SystemRoot%\\Temp)",
            (Self::Ja, "win-crash-dumps") => "Windows クラッシュダンプ",
            (Self::Ja, "win-d3d-cache") => "Direct3D シェーダーキャッシュ",
            (Self::Ja, "npm-cache-win") => "npm キャッシュ",
            (Self::Ja, "pip-cache-win") => "pip ダウンロードキャッシュ",
            (Self::Ja, "uv-cache-win") => "uv パッケージキャッシュ",
            (Self::Ja, "nuget-cache-win") => "NuGet HTTP キャッシュ",
            (Self::Ja, "jetbrains-caches-win") => "JetBrains IDE キャッシュ",
            (Self::Ja, "manual-win-update") => "Windows Update キャッシュ（手動）",
            (Self::Ja, "manual-win-wer") => "WER アーカイブ（手動）",

            // ko
            (Self::Ko, "user-app-caches") => "사용자 앱 캐시",
            (Self::Ko, "user-app-logs") => "사용자 앱 로그",
            (Self::Ko, "user-diagnostic-reports") => "충돌 및 진단 리포트",
            (Self::Ko, "mail-downloads") => "Apple Mail 첨부 캐시",
            (Self::Ko, "darwin-user-temp") => "사용자 임시 파일 ($TMPDIR)",
            (Self::Ko, "system-tmp-user-files") => "/private/tmp 오래된 사용자 파일",
            (Self::Ko, "broken-plists") => "손상된 환경설정 (.plist)",
            (Self::Ko, "dangling-launch-agents") => "깨진 사용자 LaunchAgents",
            (Self::Ko, "system-caches") => "시스템 캐시 (/Library/Caches)",
            (Self::Ko, "system-logs") => "시스템 로그 (/Library/Logs)",
            (Self::Ko, "xcode-derived-data") => "Xcode DerivedData",
            (Self::Ko, "xcode-device-support") => "Xcode DeviceSupport 심볼",
            (Self::Ko, "xcode-archives") => "Xcode 아카이브",
            (Self::Ko, "core-simulator-caches") => "CoreSimulator 캐시",
            (Self::Ko, "core-simulator-devices") => "CoreSimulator 기기 (수동)",
            (Self::Ko, "homebrew-cache") => "Homebrew 다운로드 캐시",
            (Self::Ko, "cargo-registry-cache") => "Cargo 레지스트리 캐시",
            (Self::Ko, "cargo-registry-src") => "Cargo 압축 해제 소스",
            (Self::Ko, "cargo-git-checkouts") => "Cargo Git 체크아웃",
            (Self::Ko, "npm-cache") => "npm 캐시",
            (Self::Ko, "yarn-cache") => "Yarn 캐시",
            (Self::Ko, "pnpm-store") => "pnpm 저장소",
            (Self::Ko, "bun-cache") => "Bun 설치 캐시",
            (Self::Ko, "pip-cache") => "Python pip 캐시",
            (Self::Ko, "uv-cache") => "Python uv 캐시",
            (Self::Ko, "swiftpm-cache") => "SwiftPM 캐시",
            (Self::Ko, "cocoapods-cache") => "CocoaPods 캐시",
            (Self::Ko, "go-build-cache") => "Go 빌드 캐시",
            (Self::Ko, "go-mod-cache") => "Go 모듈 캐시",
            (Self::Ko, "gradle-caches") => "Gradle 빌드 캐시",
            (Self::Ko, "maven-repo") => "Maven 로컬 저장소",
            (Self::Ko, "jetbrains-caches") => "JetBrains IDE 캐시",
            (Self::Ko, "docker-desktop-data") => "Docker Desktop 데이터 (수동)",
            (Self::Ko, "orbstack-data") => "OrbStack 데이터 (수동)",
            (Self::Ko, "colima-data") => "Colima VM 데이터 (수동)",
            (Self::Ko, "ollama-models") => "Ollama 로컬 모델 (수동)",
            (Self::Ko, "huggingface-cache") => "HuggingFace 캐시 (수동)",
            (Self::Ko, "safari-cache") => "Safari 캐시",
            (Self::Ko, "chrome-cache") => "Google Chrome 캐시",
            (Self::Ko, "arc-cache") => "Arc 캐시",
            (Self::Ko, "edge-cache") => "Microsoft Edge 캐시",
            (Self::Ko, "brave-cache") => "Brave 캐시",
            (Self::Ko, "firefox-cache") => "Firefox 캐시",
            (Self::Ko, "user-trash") => "사용자 휴지통 (~/.Trash)",
            (Self::Ko, "volume-trashes") => "외장 볼륨 휴지통",
            (Self::Ko, "xdg-user-caches") => "사용자 앱 캐시 ($XDG_CACHE_HOME)",
            (Self::Ko, "linux-thumbnails") => "썸네일 캐시",
            (Self::Ko, "linux-tmp-stale") => "/tmp 오래된 임시 파일",
            (Self::Ko, "linux-var-tmp-stale") => "/var/tmp 오래된 임시 파일",
            (Self::Ko, "linux-trash") => "FreeDesktop 휴지통",
            (Self::Ko, "chrome-cache-linux" | "chrome-cache-win") => "Google Chrome 캐시",
            (Self::Ko, "chromium-cache-linux") => "Chromium 캐시",
            (Self::Ko, "brave-cache-linux" | "brave-cache-win") => "Brave 캐시",
            (Self::Ko, "edge-cache-linux" | "edge-cache-win") => "Microsoft Edge 캐시",
            (Self::Ko, "firefox-cache-linux" | "firefox-cache-win") => "Firefox 캐시",
            (Self::Ko, "pnpm-cache") => "pnpm 캐시",
            (Self::Ko, "gradle-cache") => "Gradle 캐시",
            (Self::Ko, "ccache-linux") => "ccache / sccache 컴파일 캐시",
            (Self::Ko, "manual-apt-cache") => "APT 패키지 캐시 (수동)",
            (Self::Ko, "manual-docker-linux" | "manual-docker-win") => "Docker 데이터 (수동)",
            (Self::Ko, "manual-journald") => "systemd 저널 로그 (수동)",
            (Self::Ko, "win-user-temp") => "사용자 임시 파일 (%LOCALAPPDATA%\\Temp)",
            (Self::Ko, "win-system-temp") => "시스템 임시 파일 (%SystemRoot%\\Temp)",
            (Self::Ko, "win-crash-dumps") => "Windows 크래시 덤프",
            (Self::Ko, "win-d3d-cache") => "Direct3D 셰이더 캐시",
            (Self::Ko, "npm-cache-win") => "npm 캐시",
            (Self::Ko, "pip-cache-win") => "pip 다운로드 캐시",
            (Self::Ko, "uv-cache-win") => "uv 패키지 캐시",
            (Self::Ko, "nuget-cache-win") => "NuGet HTTP 캐시",
            (Self::Ko, "jetbrains-caches-win") => "JetBrains IDE 캐시",
            (Self::Ko, "manual-win-update") => "Windows 업데이트 캐시 (수동)",
            (Self::Ko, "manual-win-wer") => "Windows 오류 보고서 (수동)",

            // es
            (Self::Es, "user-app-caches") => "Cachés de apps de usuario",
            (Self::Es, "user-app-logs") => "Registros de apps de usuario",
            (Self::Es, "user-diagnostic-reports") => "Informes de fallos y diagnóstico",
            (Self::Es, "mail-downloads") => "Adjuntos en caché de Mail",
            (Self::Es, "darwin-user-temp") => "Archivos temporales ($TMPDIR)",
            (Self::Es, "system-tmp-user-files") => "Archivos antiguos en /private/tmp",
            (Self::Es, "broken-plists") => "Preferencias dañadas (.plist)",
            (Self::Es, "dangling-launch-agents") => "LaunchAgents huérfanos",
            (Self::Es, "system-caches") => "Cachés del sistema (/Library/Caches)",
            (Self::Es, "system-logs") => "Registros del sistema (/Library/Logs)",
            (Self::Es, "xcode-derived-data") => "Xcode DerivedData",
            (Self::Es, "xcode-device-support") => "Símbolos DeviceSupport de Xcode",
            (Self::Es, "xcode-archives") => "Archivos de Xcode",
            (Self::Es, "core-simulator-caches") => "Cachés de CoreSimulator",
            (Self::Es, "core-simulator-devices") => "Dispositivos CoreSimulator (manual)",
            (Self::Es, "homebrew-cache") => "Caché de descargas de Homebrew",
            (Self::Es, "cargo-registry-cache") => "Caché del registro de Cargo",
            (Self::Es, "cargo-registry-src") => "Fuentes extraídas de Cargo",
            (Self::Es, "cargo-git-checkouts") => "Checkouts Git de Cargo",
            (Self::Es, "npm-cache") => "Caché de npm",
            (Self::Es, "yarn-cache") => "Caché de Yarn",
            (Self::Es, "pnpm-store") => "Almacén de pnpm",
            (Self::Es, "bun-cache") => "Caché de Bun",
            (Self::Es, "pip-cache") => "Caché de pip (Python)",
            (Self::Es, "uv-cache") => "Caché de uv (Python)",
            (Self::Es, "swiftpm-cache") => "Caché de SwiftPM",
            (Self::Es, "cocoapods-cache") => "Caché de CocoaPods",
            (Self::Es, "go-build-cache") => "Caché de compilación Go",
            (Self::Es, "go-mod-cache") => "Caché de módulos Go",
            (Self::Es, "gradle-caches") => "Cachés de Gradle",
            (Self::Es, "maven-repo") => "Repositorio local de Maven",
            (Self::Es, "jetbrains-caches") => "Cachés de JetBrains IDE",
            (Self::Es, "docker-desktop-data") => "Datos de Docker Desktop (manual)",
            (Self::Es, "orbstack-data") => "Datos de OrbStack (manual)",
            (Self::Es, "colima-data") => "Datos de Colima VM (manual)",
            (Self::Es, "ollama-models") => "Modelos locales de Ollama (manual)",
            (Self::Es, "huggingface-cache") => "Caché de HuggingFace (manual)",
            (Self::Es, "safari-cache") => "Caché de Safari",
            (Self::Es, "chrome-cache") => "Caché de Google Chrome",
            (Self::Es, "arc-cache") => "Caché de Arc",
            (Self::Es, "edge-cache") => "Caché de Microsoft Edge",
            (Self::Es, "brave-cache") => "Caché de Brave",
            (Self::Es, "firefox-cache") => "Caché de Firefox",
            (Self::Es, "user-trash") => "Papelera de usuario (~/.Trash)",
            (Self::Es, "volume-trashes") => "Papeleras de volúmenes externos",
            (Self::Es, "xdg-user-caches") => "Cachés de usuario ($XDG_CACHE_HOME)",
            (Self::Es, "linux-thumbnails") => "Caché de miniaturas",
            (Self::Es, "linux-tmp-stale") => "Temporales antiguos (/tmp)",
            (Self::Es, "linux-var-tmp-stale") => "Temporales antiguos (/var/tmp)",
            (Self::Es, "linux-trash") => "Papelera FreeDesktop",
            (Self::Es, "chrome-cache-linux" | "chrome-cache-win") => "Caché de Google Chrome",
            (Self::Es, "chromium-cache-linux") => "Caché de Chromium",
            (Self::Es, "brave-cache-linux" | "brave-cache-win") => "Caché de Brave",
            (Self::Es, "edge-cache-linux" | "edge-cache-win") => "Caché de Microsoft Edge",
            (Self::Es, "firefox-cache-linux" | "firefox-cache-win") => "Caché de Firefox",
            (Self::Es, "pnpm-cache") => "Caché de pnpm",
            (Self::Es, "gradle-cache") => "Caché de Gradle",
            (Self::Es, "ccache-linux") => "Caché de compilación ccache/sccache",
            (Self::Es, "manual-apt-cache") => "Caché APT (manual)",
            (Self::Es, "manual-docker-linux" | "manual-docker-win") => "Datos de Docker (manual)",
            (Self::Es, "manual-journald") => "Registros systemd journal (manual)",
            (Self::Es, "win-user-temp") => "Temporales de usuario (%LOCALAPPDATA%\\Temp)",
            (Self::Es, "win-system-temp") => "Temporales del sistema (%SystemRoot%\\Temp)",
            (Self::Es, "win-crash-dumps") => "Volcados de fallos de Windows",
            (Self::Es, "win-d3d-cache") => "Caché de sombreadores Direct3D",
            (Self::Es, "npm-cache-win") => "Caché de npm",
            (Self::Es, "pip-cache-win") => "Caché de pip",
            (Self::Es, "uv-cache-win") => "Caché de uv",
            (Self::Es, "nuget-cache-win") => "Caché HTTP de NuGet",
            (Self::Es, "jetbrains-caches-win") => "Cachés de JetBrains IDE",
            (Self::Es, "manual-win-update") => "Caché de Windows Update (manual)",
            (Self::Es, "manual-win-wer") => "Archivo WER de Windows (manual)",

            _ => fallback,
        }
    }

    // =========================================================================
    // Natural-grammar parameterized formatters
    // =========================================================================

    pub fn fmt_files(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "file" } else { "files" }),
            Self::ZhCn => format!("{c} 个文件"),
            Self::Ja => format!("{c} ファイル"),
            Self::Ko => format!("파일 {c}개"),
            Self::Es => format!("{c} {}", if n == 1 { "archivo" } else { "archivos" }),
        }
    }

    pub fn fmt_dirs(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "dir" } else { "dirs" }),
            Self::ZhCn => format!("{c} 个目录"),
            Self::Ja => format!("{c} フォルダ"),
            Self::Ko => format!("폴더 {c}개"),
            Self::Es => format!("{c} {}", if n == 1 { "carpeta" } else { "carpetas" }),
        }
    }

    pub fn fmt_items(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "item" } else { "items" }),
            Self::ZhCn => format!("{c} 项"),
            Self::Ja => format!("{c} 項目"),
            Self::Ko => format!("{c}개 항목"),
            Self::Es => format!("{c} {}", if n == 1 { "elemento" } else { "elementos" }),
        }
    }

    pub fn fmt_apps(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "app" } else { "apps" }),
            Self::ZhCn => format!("{c} 个应用"),
            Self::Ja => format!("{c} 個のアプリ"),
            Self::Ko => format!("앱 {c}개"),
            Self::Es => format!("{c} {}", if n == 1 { "app" } else { "apps" }),
        }
    }

    pub fn fmt_orphans(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "orphan" } else { "orphans" }),
            Self::ZhCn => format!("{c} 个残留"),
            Self::Ja => format!("{c} 件の残留"),
            Self::Ko => format!("잔여물 {c}개"),
            Self::Es => format!("{c} {}", if n == 1 { "huérfano" } else { "huérfanos" }),
        }
    }

    pub fn fmt_user_agents(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "user agent" } else { "user agents" }),
            Self::ZhCn => format!("{c} 个用户代理"),
            Self::Ja => format!("{c} 件のユーザー項目"),
            Self::Ko => format!("사용자 에이전트 {c}개"),
            Self::Es => format!("{c} {}", if n == 1 { "agente usuario" } else { "agentes usuario" }),
        }
    }

    pub fn fmt_snapshots(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "local snapshot" } else { "local snapshots" }),
            Self::ZhCn => format!("{c} 个本地快照"),
            Self::Ja => format!("{c} 件のローカルスナップショット"),
            Self::Ko => format!("로컬 스냅샷 {c}개"),
            Self::Es => format!("{c} {}", if n == 1 { "instantánea local" } else { "instantáneas locales" }),
        }
    }

    pub fn fmt_large_files(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "large file" } else { "large files" }),
            Self::ZhCn => format!("{c} 个大文件"),
            Self::Ja => format!("{c} 件の大きなファイル"),
            Self::Ko => format!("대용량 파일 {c}개"),
            Self::Es => format!("{c} {}", if n == 1 { "archivo grande" } else { "archivos grandes" }),
        }
    }

    pub fn fmt_records(self, n: u64) -> String {
        let c = format_count(n);
        match self {
            Self::En => format!("{c} {}", if n == 1 { "record" } else { "records" }),
            Self::ZhCn => format!("{c} 条记录"),
            Self::Ja => format!("{c} 件の記録"),
            Self::Ko => format!("기록 {c}건"),
            Self::Es => format!("{c} {}", if n == 1 { "registro" } else { "registros" }),
        }
    }

    pub fn fmt_and_more_items(self, n: u64) -> String {
        let items = self.fmt_items(n);
        match self {
            Self::En => format!("… and {items} more"),
            Self::ZhCn => format!("… 以及另外 {items}"),
            Self::Ja => format!("… 他 {items}"),
            Self::Ko => format!("… 외 {items}"),
            Self::Es => format!("… y {items} más"),
        }
    }

    pub fn fmt_and_more_records(self, n: u64) -> String {
        let recs = self.fmt_records(n);
        match self {
            Self::En => format!("… and {recs} more"),
            Self::ZhCn => format!("… 以及另外 {recs}"),
            Self::Ja => format!("… 他 {recs}"),
            Self::Ko => format!("… 외 {recs}"),
            Self::Es => format!("… y {recs} más"),
        }
    }

    pub fn fmt_and_more_snapshots(self, n: u64) -> String {
        let snaps = self.fmt_snapshots(n);
        match self {
            Self::En => format!("… and {snaps} more"),
            Self::ZhCn => format!("… 以及另外 {snaps}"),
            Self::Ja => format!("… 他 {snaps}"),
            Self::Ko => format!("… 외 {snaps}"),
            Self::Es => format!("… y {snaps} más"),
        }
    }

    pub fn fmt_free_short(self, size: &str) -> String {
        match self {
            Self::En => format!("{size} free"),
            Self::ZhCn => format!("{size} 可用"),
            Self::Ja => format!("空き {size}"),
            Self::Ko => format!("{size} 여유"),
            Self::Es => format!("{size} libres"),
        }
    }

    pub fn fmt_free_of(self, free: &str, total: &str) -> String {
        match self {
            Self::En => format!("{free} strict free of {total}"),
            Self::ZhCn => format!("严格可用 {free} / 共 {total}"),
            Self::Ja => format!("空き {free} / 合計 {total}"),
            Self::Ko => format!("엄격 여유 {free} / 전체 {total}"),
            Self::Es => format!("{free} libres estrictos de {total}"),
        }
    }

    pub fn fmt_total(self, total: &str) -> String {
        match self {
            Self::En => format!("{total} total"),
            Self::ZhCn => format!("总计 {total}"),
            Self::Ja => format!("合計 {total}"),
            Self::Ko => format!("전체 {total}"),
            Self::Es => format!("{total} total"),
        }
    }

    pub fn fmt_mode_pill(self, mode: ExecutionMode) -> String {
        match (self, mode) {
            (Self::En, ExecutionMode::Trash) => "Mode: Trash",
            (Self::En, ExecutionMode::Permanent) => "Mode: Permanent",
            (Self::En, ExecutionMode::DryRun) => "Mode: Dry Run",
            (Self::ZhCn, ExecutionMode::Trash) => "模式：废纸篓",
            (Self::ZhCn, ExecutionMode::Permanent) => "模式：永删",
            (Self::ZhCn, ExecutionMode::DryRun) => "模式：试运行",
            (Self::Ja, ExecutionMode::Trash) => "モード: ゴミ箱",
            (Self::Ja, ExecutionMode::Permanent) => "モード: 完全削除",
            (Self::Ja, ExecutionMode::DryRun) => "モード: 試運転",
            (Self::Ko, ExecutionMode::Trash) => "모드: 휴지통",
            (Self::Ko, ExecutionMode::Permanent) => "모드: 영구삭제",
            (Self::Ko, ExecutionMode::DryRun) => "모드: 모의",
            (Self::Es, ExecutionMode::Trash) => "Modo: Papelera",
            (Self::Es, ExecutionMode::Permanent) => "Modo: Perm.",
            (Self::Es, ExecutionMode::DryRun) => "Modo: Simul.",
        }
        .to_string()
    }

    pub fn fmt_selected_bytes(self, count: usize, size: &str, approx: bool) -> String {
        let tilde = if approx { "~" } else { "" };
        match self {
            Self::En => format!("{count} selected ({tilde}{size})"),
            Self::ZhCn => format!("已选 {count} 项 ({tilde}{size})"),
            Self::Ja => format!("{count} 件選択 ({tilde}{size})"),
            Self::Ko => format!("{count}개 선택 ({tilde}{size})"),
            Self::Es => format!("{count} seleccionados ({tilde}{size})"),
        }
    }

    pub fn fmt_reclaimable(self, size: &str) -> String {
        match self {
            Self::En => format!("Reclaimable: {size}"),
            Self::ZhCn => format!("可释放：{size}"),
            Self::Ja => format!("解放可能: {size}"),
            Self::Ko => format!("확보 가능: {size}"),
            Self::Es => format!("Recuperable: {size}"),
        }
    }

    pub fn fmt_unix_age(self, ts_secs: i64) -> String {
        if ts_secs <= 0 {
            return self.t().common_unknown.to_string();
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now <= ts_secs {
            return self.t().common_just_now.to_string();
        }
        let age = format_age((now - ts_secs) as u64);
        match self {
            Self::En => format!("{age} ago"),
            Self::ZhCn => format!("{age}前"),
            Self::Ja => format!("{age}前"),
            Self::Ko => format!("{age} 전"),
            Self::Es => format!("hace {age}"),
        }
    }

    pub fn fmt_language_switched(self) -> String {
        match self {
            Self::En => "Language switched to English.".to_string(),
            Self::ZhCn => "界面语言已切换为简体中文。".to_string(),
            Self::Ja => "表示言語を日本語に切り替えました。".to_string(),
            Self::Ko => "언어가 한국어로 변경되었습니다.".to_string(),
            Self::Es => "Idioma cambiado a Español.".to_string(),
        }
    }

    pub fn fmt_progress(self, label: &str, entries: u64, bytes: Option<&str>) -> String {
        let e = format_count(entries);
        match (self, bytes) {
            (Self::En, Some(b)) => format!("{label}  {e} entries • {b}"),
            (Self::En, None) => format!("{label}  {e} entries"),
            (Self::ZhCn, Some(b)) => format!("{label}  {e} 条目 • {b}"),
            (Self::ZhCn, None) => format!("{label}  {e} 条目"),
            (Self::Ja, Some(b)) => format!("{label}  {e} 件 • {b}"),
            (Self::Ja, None) => format!("{label}  {e} 件"),
            (Self::Ko, Some(b)) => format!("{label}  {e}개 • {b}"),
            (Self::Ko, None) => format!("{label}  {e}개"),
            (Self::Es, Some(b)) => format!("{label}  {e} entradas • {b}"),
            (Self::Es, None) => format!("{label}  {e} entradas"),
        }
    }

    pub fn fmt_smart_care_hero_sub_done(self, size: &str, safe_n: u64, total_n: u64) -> String {
        let s = format_count(safe_n);
        let t = format_count(total_n);
        match self {
            Self::En => format!(
                "{size} found across {s} safe item(s) ({t} total candidates). Every deletion defaults to Trash with RENAME_EXCL audit restore."
            ),
            Self::ZhCn => format!(
                "在 {s} 个安全项中发现 {size}（共 {t} 个候选项）。所有删除默认移至废纸篓，并支持 RENAME_EXCL 审计恢复。"
            ),
            Self::Ja => format!(
                "{s} 件の安全な項目で {size} を検出しました（候補計 {t} 件）。削除は既定でゴミ箱移動となり、RENAME_EXCL 監査復元に対応します。"
            ),
            Self::Ko => format!(
                "안전 항목 {s}개에서 {size} 발견(전체 후보 {t}개). 모든 삭제는 기본적으로 휴지통으로 이동하며 RENAME_EXCL 감사 복구를 지원합니다."
            ),
            Self::Es => format!(
                "Se encontraron {size} en {s} elemento(s) seguro(s) ({t} candidatos totales). Toda eliminación usa Papelera con restauración RENAME_EXCL."
            ),
        }
    }

    pub fn fmt_smart_care_action_ready(self, safe_n: u64) -> String {
        let s = format_count(safe_n);
        match self {
            Self::En => format!("{s} safe item(s) ready — opens Cancel-default confirmation modal."),
            Self::ZhCn => format!("{s} 个安全项已就绪 — 点击将打开默认“取消”的确认窗口。"),
            Self::Ja => format!("{s} 件の安全な項目が準備完了 — キャンセル既定の確認ダイアログが開きます。"),
            Self::Ko => format!("안전 항목 {s}개 준비됨 — 취소 기본값 확인 창이 열립니다."),
            Self::Es => format!("{s} elemento(s) seguro(s) listo(s) — abre confirmación con Cancelar por defecto."),
        }
    }

    pub fn fmt_smart_care_busy_sub(self, busy_label: &str) -> String {
        let trimmed = busy_label.trim_end_matches('…').trim_end_matches("...");
        match self {
            Self::En => format!("{trimmed} — dataless iCloud downloads disabled (I1 active)."),
            Self::ZhCn => format!("{trimmed} — 已禁用 iCloud 云端占位文件下载（I1 已启用）。"),
            Self::Ja => format!("{trimmed} — iCloud 未ダウンロードファイルの取得は無効です（I1 有効）。"),
            Self::Ko => format!("{trimmed} — iCloud 미다운로드 파일 내려받기가 차단됨 (I1 활성)."),
            Self::Es => format!("{trimmed} — descargas de iCloud sin datos desactivadas (I1 activo)."),
        }
    }

    pub fn fmt_smart_care_clean_cta(self, size: Option<&str>) -> String {
        match (self, size) {
            (Self::En, Some(s)) => format!("Clean Safe Junk ({s})"),
            (Self::En, None) => "Clean Safe Junk".to_string(),
            (Self::ZhCn, Some(s)) => format!("清理安全垃圾 ({s})"),
            (Self::ZhCn, None) => "清理安全垃圾".to_string(),
            (Self::Ja, Some(s)) => format!("安全な不要データを削除 ({s})"),
            (Self::Ja, None) => "安全な不要データを削除".to_string(),
            (Self::Ko, Some(s)) => format!("안전 항목 정리 ({s})"),
            (Self::Ko, None) => "안전 항목 정리".to_string(),
            (Self::Es, Some(s)) => format!("Limpiar basura segura ({s})"),
            (Self::Es, None) => "Limpiar basura segura".to_string(),
        }
    }

    pub fn fmt_tile_cleanup_sub(self, safe_n: u64) -> String {
        let s = format_count(safe_n);
        match self {
            Self::En => format!("{s} safe item(s) ready for Trash"),
            Self::ZhCn => format!("{s} 个安全项可移至废纸篓"),
            Self::Ja => format!("{s} 件の安全項目がゴミ箱移動可能"),
            Self::Ko => format!("휴지통 이동 가능 안전 항목 {s}개"),
            Self::Es => format!("{s} seguro(s) listo(s) para Papelera"),
        }
    }

    pub fn fmt_tile_apps_sub(self, apps: u64, orphan_bytes: Option<&str>) -> String {
        let a = format_count(apps);
        match (self, orphan_bytes) {
            (Self::En, Some(b)) => format!("{a} apps indexed  •  {b} leftover"),
            (Self::En, None) => format!("{a} apps indexed • zero orphans"),
            (Self::ZhCn, Some(b)) => format!("已索引 {a} 个应用  •  残留 {b}"),
            (Self::ZhCn, None) => format!("已索引 {a} 个应用 • 无残留"),
            (Self::Ja, Some(b)) => format!("{a} 個のアプリ  •  残留 {b}"),
            (Self::Ja, None) => format!("{a} 個のアプリ • 残留なし"),
            (Self::Ko, Some(b)) => format!("앱 {a}개 색인됨  •  잔여물 {b}"),
            (Self::Ko, None) => format!("앱 {a}개 색인됨 • 잔여물 없음"),
            (Self::Es, Some(b)) => format!("{a} apps indexadas  •  {b} residuales"),
            (Self::Es, None) => format!("{a} apps indexadas • sin huérfanos"),
        }
    }

    pub fn fmt_tile_perf_sub(self, total_agents: u64, snapshots: u64) -> String {
        let a = format_count(total_agents);
        let sn = self.fmt_snapshots(snapshots);
        match self {
            Self::En => format!("{a} total LaunchAgents  •  {sn}"),
            Self::ZhCn => format!("共 {a} 个 LaunchAgent  •  {sn}"),
            Self::Ja => format!("LaunchAgents 計 {a} 件  •  {sn}"),
            Self::Ko => format!("전체 LaunchAgents {a}개  •  {sn}"),
            Self::Es => format!("{a} LaunchAgents en total  •  {sn}"),
        }
    }

    pub fn fmt_tile_clutter_sub(self, large_n: u64, dup_groups: u64) -> String {
        let lf = self.fmt_large_files(large_n);
        let dg = format_count(dup_groups);
        match self {
            Self::En => format!("{lf} • {dg} dup group(s)"),
            Self::ZhCn => format!("{lf} • {dg} 组重复"),
            Self::Ja => format!("{lf} • 重複 {dg} グループ"),
            Self::Ko => format!("{lf} • 중복 {dg}그룹"),
            Self::Es => format!("{lf} • {dg} grupo(s) dup."),
        }
    }

    pub fn fmt_snapshot_banner(self, count: usize) -> String {
        match self {
            Self::En => format!(
                "{count} APFS local snapshot(s) active — deleted blocks may remain Purgeable until thinned."
            ),
            Self::ZhCn => format!(
                "检测到 {count} 个 APFS 本地快照 — 删除后的块在精简快照前可能仍显示为“可清除”。"
            ),
            Self::Ja => format!(
                "{count} 件の APFS ローカルスナップショットが有効です — 削除領域は縮小までパージ可能のまま残る場合があります。"
            ),
            Self::Ko => format!(
                "APFS 로컬 스냅샷 {count}개 활성 — 정리 전까지 삭제된 공간이 제거 가능 상태로 남을 수 있습니다."
            ),
            Self::Es => format!(
                "{count} instantánea(s) local(es) APFS activa(s) — el espacio borrado puede quedar como Purgable hasta reducirlas."
            ),
        }
    }

    pub fn fmt_clean_btn(self, selected: usize, eligible: Option<usize>) -> String {
        match (self, eligible) {
            (Self::En, Some(e)) => format!("Clean ({e} eligible)"),
            (Self::En, None) if selected > 0 => format!("Clean Selected ({selected})"),
            (Self::En, None) => "Clean Selected".to_string(),
            (Self::ZhCn, Some(e)) => format!("清理（{e} 项可用）"),
            (Self::ZhCn, None) if selected > 0 => format!("清理已选 ({selected})"),
            (Self::ZhCn, None) => "清理已选".to_string(),
            (Self::Ja, Some(e)) => format!("削除 ({e} 件対象)"),
            (Self::Ja, None) if selected > 0 => format!("選択項目を削除 ({selected})"),
            (Self::Ja, None) => "選択項目を削除".to_string(),
            (Self::Ko, Some(e)) => format!("정리 ({e}개 가능)"),
            (Self::Ko, None) if selected > 0 => format!("선택 항목 정리 ({selected})"),
            (Self::Ko, None) => "선택 항목 정리".to_string(),
            (Self::Es, Some(e)) => format!("Limpiar ({e} aptos)"),
            (Self::Es, None) if selected > 0 => format!("Limpiar ({selected})"),
            (Self::Es, None) => "Limpiar selección".to_string(),
        }
    }

    pub fn fmt_launch_agents_sub(self, shown: usize, total: usize) -> String {
        let s = format_count(shown as u64);
        let t = format_count(total as u64);
        match self {
            Self::En => format!("{s} shown of {t} LaunchAgent(s). Only non-Apple User agents can be toggled."),
            Self::ZhCn => format!("显示 {s} / {t} 个 LaunchAgent。仅支持切换非 Apple 的用户代理。"),
            Self::Ja => format!("{t} 件中 {s} 件表示。Apple 以外のユーザー項目のみ切り替え可能です。"),
            Self::Ko => format!("전체 {t}개 중 {s}개 표시됨. 비-Apple 사용자 에이전트만 전환할 수 있습니다."),
            Self::Es => format!("{s} de {t} LaunchAgent(s). Solo se pueden alternar agentes de usuario no Apple."),
        }
    }

    pub fn fmt_apps_no_match(self, query: &str, filter: &str) -> String {
        if query.is_empty() {
            match self {
                Self::En => format!("No applications match the \"{filter}\" filter."),
                Self::ZhCn => format!("没有匹配“{filter}”筛选条件的应用。"),
                Self::Ja => format!("「{filter}」フィルタに一致するアプリがありません。"),
                Self::Ko => format!("\"{filter}\" 필터와 일치하는 앱이 없습니다."),
                Self::Es => format!("Ninguna app coincide con el filtro \"{filter}\"."),
            }
        } else {
            match self {
                Self::En => format!("No installed apps match \"{query}\" ({filter})."),
                Self::ZhCn => format!("没有匹配“{query}”的应用（{filter}）。"),
                Self::Ja => format!("「{query}」（{filter}）に一致するアプリがありません。"),
                Self::Ko => format!("\"{query}\" ({filter})와 일치하는 앱이 없습니다."),
                Self::Es => format!("Ninguna app coincide con \"{query}\" ({filter})."),
            }
        }
    }

    pub fn fmt_app_deletable(self, size: &str) -> String {
        match self {
            Self::En => format!("{size} deletable"),
            Self::ZhCn => format!("可删除 {size}"),
            Self::Ja => format!("削除可能 {size}"),
            Self::Ko => format!("삭제 가능 {size}"),
            Self::Es => format!("{size} eliminables"),
        }
    }

    pub fn fmt_shared_containers_kept(self, n: usize) -> String {
        match self {
            Self::En => format!("Preserving {n} shared <TeamID>.* Group Container(s) used by sibling apps."),
            Self::ZhCn => format!("已保留 {n} 个供其他同团队应用共享的 <TeamID>.* 组容器。"),
            Self::Ja => format!("他アプリと共有中の <TeamID>.* グループコンテナ {n} 件を保持します。"),
            Self::Ko => format!("다른 앱과 공유 중인 <TeamID>.* 그룹 컨테이너 {n}개를 보존합니다."),
            Self::Es => format!("Se conservan {n} contenedor(es) de grupo <TeamID>.* compartidos."),
        }
    }

    pub fn fmt_clean_orphans_btn(self, n: usize) -> String {
        if n == 0 {
            self.t().apps_clean_orphans.to_string()
        } else {
            format!("{} ({n})", self.t().apps_clean_orphans)
        }
    }

    pub fn fmt_remove_selected_btn(self, perm: bool, n: usize) -> String {
        let base = if perm {
            self.t().clutter_delete_perm
        } else {
            self.t().clutter_move_trash
        };
        if n == 0 {
            base.to_string()
        } else {
            format!("{base} ({n})")
        }
    }

    pub fn fmt_dup_group_header(self, idx: usize, short_hash: &str) -> String {
        match self {
            Self::En => format!("Group {}  •  {short_hash}", idx + 1),
            Self::ZhCn => format!("第 {} 组  •  {short_hash}", idx + 1),
            Self::Ja => format!("グループ {}  •  {short_hash}", idx + 1),
            Self::Ko => format!("그룹 {}  •  {short_hash}", idx + 1),
            Self::Es => format!("Grupo {}  •  {short_hash}", idx + 1),
        }
    }

    pub fn fmt_dup_group_meta(self, each_size: &str, reclaim: &str) -> String {
        match self {
            Self::En => format!("{each_size} each  •  {reclaim} reclaimable"),
            Self::ZhCn => format!("每份 {each_size}  •  可释放 {reclaim}"),
            Self::Ja => format!("各 {each_size}  •  解放可能 {reclaim}"),
            Self::Ko => format!("각 {each_size}  •  확보 가능 {reclaim}"),
            Self::Es => format!("{each_size} c/u  •  {reclaim} recuperables"),
        }
    }

    pub fn fmt_dupes_kept_newest_status(self, n: usize) -> String {
        match self {
            Self::En => format!("Selected {n} older duplicate copy/copies while keeping the newest copy per group."),
            Self::ZhCn => format!("已选中 {n} 份较旧的重复副本，每组均保留最新一份。"),
            Self::Ja => format!("各グループの最新ファイルを残し、古い重複 {n} 件を選択しました。"),
            Self::Ko => format!("그룹별 최신 사본을 유지하고 오래된 중복 파일 {n}개를 선택했습니다."),
            Self::Es => format!("Se seleccionaron {n} copia(s) antigua(s), manteniendo la más reciente por grupo."),
        }
    }

    pub fn fmt_space_header_meta(self, alloc: &str, files: u64, dirs: u64, ms: u64) -> String {
        let f = self.fmt_files(files);
        let d = self.fmt_dirs(dirs);
        let t = format_count(ms);
        match self {
            Self::En => format!("{alloc} allocated  •  {f}  •  {d}  •  {t} ms"),
            Self::ZhCn => format!("已分配 {alloc}  •  {f}  •  {d}  •  {t} ms"),
            Self::Ja => format!("割当 {alloc}  •  {f}  •  {d}  •  {t} ms"),
            Self::Ko => format!("할당 {alloc}  •  {f}  •  {d}  •  {t} ms"),
            Self::Es => format!("{alloc} asignados  •  {f}  •  {d}  •  {t} ms"),
        }
    }

    pub fn fmt_tx_restorable(self, n: u64) -> String {
        match self {
            Self::En => format!("{n} restorable"),
            Self::ZhCn => format!("{n} 项可恢复"),
            Self::Ja => format!("{n} 件復元可能"),
            Self::Ko => format!("{n}개 복구 가능"),
            Self::Es => format!("{n} restaurables"),
        }
    }

    pub fn fmt_tx_records_title(self, n: usize) -> String {
        match self {
            Self::En => format!("Records preview ({n} total)"),
            Self::ZhCn => format!("记录预览（共 {n} 条）"),
            Self::Ja => format!("記録プレビュー（計 {n} 件）"),
            Self::Ko => format!("기록 미리보기 (총 {n}건)"),
            Self::Es => format!("Vista previa de registros ({n} en total)"),
        }
    }

    pub fn fmt_confirm_mode_badge(self, action: &crate::state::GuiAction, mode: ExecutionMode) -> &'static str {
        let t = self.t();
        match action {
            crate::state::GuiAction::RestoreTransaction(_) => t.badge_restore,
            crate::state::GuiAction::RunMaintenance(_) => t.badge_maintenance,
            crate::state::GuiAction::ToggleLaunchAgent { .. } => t.badge_launch_agent,
            crate::state::GuiAction::TerminateProcess { force: true, .. } => t.badge_force_quit,
            crate::state::GuiAction::TerminateProcess { force: false, .. } => t.badge_quit_proc,
            _ => self.mode_badge_trash(mode),
        }
    }

    pub fn severity_label(self, sev: AlertSeverity) -> &'static str {
        let t = self.t();
        match sev {
            AlertSeverity::Critical => t.mon_sev_crit,
            AlertSeverity::Warning => t.mon_sev_warn,
            AlertSeverity::Info => t.mon_sev_info,
        }
    }

    pub fn anomaly_label(self, kind: ProcessAnomalyKind) -> &'static str {
        let t = self.t();
        match kind {
            ProcessAnomalyKind::HighCpu => t.mon_anom_cpu,
            ProcessAnomalyKind::HighMemory => t.mon_anom_mem,
            ProcessAnomalyKind::Zombie => t.mon_anom_zombie,
            ProcessAnomalyKind::UninterruptibleHang => t.mon_anom_hang,
            ProcessAnomalyKind::ErrorStorm => t.mon_anom_err_storm,
        }
    }

    pub fn log_kind_label(self, kind: LogEventKind) -> &'static str {
        let t = self.t();
        match kind {
            LogEventKind::Crash => t.mon_log_crash,
            LogEventKind::HangOrSpin => t.mon_log_hang,
            LogEventKind::CpuResource => t.mon_log_cpu,
            LogEventKind::DiskWrites => t.mon_log_disk,
            LogEventKind::Wakeups => t.mon_log_wakeups,
            LogEventKind::MemoryJetsam => t.mon_log_jetsam,
            LogEventKind::UnifiedError => t.mon_log_burst,
        }
    }

    pub fn recommendation_title(self, id: RecommendationId) -> &'static str {
        match (self, id) {
            (Self::En, RecommendationId::InspectOrQuitHighCpu) => "Check work or quit runaway process",
            (Self::ZhCn, RecommendationId::InspectOrQuitHighCpu) => "检查任务或退出异常高占用进程",
            (Self::Ja, RecommendationId::InspectOrQuitHighCpu) => "処理を確認するか高負荷プロセスを終了",
            (Self::Ko, RecommendationId::InspectOrQuitHighCpu) => "작업 확인 또는 고부하 프로세스 종료",
            (Self::Es, RecommendationId::InspectOrQuitHighCpu) => "Revisar o cerrar el proceso",

            (Self::En, RecommendationId::RestartOrResetHighMemory) => "Restart app to reclaim memory",
            (Self::ZhCn, RecommendationId::RestartOrResetHighMemory) => "重启应用以释放内存",
            (Self::Ja, RecommendationId::RestartOrResetHighMemory) => "アプリを再起動してメモリを解放",
            (Self::Ko, RecommendationId::RestartOrResetHighMemory) => "앱을 재시작하여 메모리 회수",
            (Self::Es, RecommendationId::RestartOrResetHighMemory) => "Reiniciar la app para liberar memoria",

            (Self::En, RecommendationId::InspectZombieParent) => "Restart parent app to clear zombie",
            (Self::ZhCn, RecommendationId::InspectZombieParent) => "重启父进程以清理僵尸进程",
            (Self::Ja, RecommendationId::InspectZombieParent) => "親アプリを再起動してゾンビを回収",
            (Self::Ko, RecommendationId::InspectZombieParent) => "부모 앱 재시작으로 좀비 정리",
            (Self::Es, RecommendationId::InspectZombieParent) => "Reiniciar la app padre",

            (Self::En, RecommendationId::CheckDiskOrNetworkForHang) => "Check blocked disk or network mount",
            (Self::ZhCn, RecommendationId::CheckDiskOrNetworkForHang) => "检查磁盘或网络挂载是否卡顿",
            (Self::Ja, RecommendationId::CheckDiskOrNetworkForHang) => "ディスクやネットワーク接続を確認",
            (Self::Ko, RecommendationId::CheckDiskOrNetworkForHang) => "디스크·네트워크 마운트 지연 확인",
            (Self::Es, RecommendationId::CheckDiskOrNetworkForHang) => "Revisar disco o unidad de red",

            (Self::En, RecommendationId::SpotlightReindexHint) => "Exclude build folders from Spotlight",
            (Self::ZhCn, RecommendationId::SpotlightReindexHint) => "等待索引完成或排除构建目录",
            (Self::Ja, RecommendationId::SpotlightReindexHint) => "Spotlight の除外にビルドフォルダを追加",
            (Self::Ko, RecommendationId::SpotlightReindexHint) => "Spotlight 제외 목록에 빌드 폴더 추가",
            (Self::Es, RecommendationId::SpotlightReindexHint) => "Excluir carpetas de build en Spotlight",

            (Self::En, RecommendationId::ClearAppCachesOrReset) => "Clear app caches or reset app data",
            (Self::ZhCn, RecommendationId::ClearAppCachesOrReset) => "清理应用缓存或重置应用数据",
            (Self::Ja, RecommendationId::ClearAppCachesOrReset) => "キャッシュ削除またはアプリ設定リセット",
            (Self::Ko, RecommendationId::ClearAppCachesOrReset) => "앱 캐시 삭제 또는 데이터 초기화",
            (Self::Es, RecommendationId::ClearAppCachesOrReset) => "Limpiar cachés o restablecer la app",

            (Self::En, RecommendationId::CheckCrashLogsAndUpdateApp) => "Update app & inspect crash report",
            (Self::ZhCn, RecommendationId::CheckCrashLogsAndUpdateApp) => "更新应用并查看崩溃报告",
            (Self::Ja, RecommendationId::CheckCrashLogsAndUpdateApp) => "アプリ更新とクラッシュレポート確認",
            (Self::Ko, RecommendationId::CheckCrashLogsAndUpdateApp) => "앱 업데이트 및 크래시 리포트 확인",
            (Self::Es, RecommendationId::CheckCrashLogsAndUpdateApp) => "Actualizar app y ver informe",

            (Self::En, RecommendationId::ReduceOpenTabsOrHelpers) => "Close heavy browser tabs or helpers",
            (Self::ZhCn, RecommendationId::ReduceOpenTabsOrHelpers) => "关闭高占用标签页或扩展",
            (Self::Ja, RecommendationId::ReduceOpenTabsOrHelpers) => "重いタブ・拡張機能・ヘルパーを閉じる",
            (Self::Ko, RecommendationId::ReduceOpenTabsOrHelpers) => "무거운 탭·확장 프로그램 정리",
            (Self::Es, RecommendationId::ReduceOpenTabsOrHelpers) => "Cerrar pestañas o extensiones pesadas",

            (Self::En, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "Close heavy apps to relieve memory",
            (Self::ZhCn, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "关闭大型应用以缓解内存压力",
            (Self::Ja, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "重いアプリを終了してメモリ圧迫を軽減",
            (Self::Ko, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "메모리 압박 완화를 위해 무거운 앱 종료",
            (Self::Es, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "Cerrar apps pesadas por memoria",

            (Self::En, RecommendationId::DisableFaultyLaunchAgent) => "Disable matching user LaunchAgent",
            (Self::ZhCn, RecommendationId::DisableFaultyLaunchAgent) => "禁用或排查对应 LaunchAgent",
            (Self::Ja, RecommendationId::DisableFaultyLaunchAgent) => "該当する LaunchAgent を無効化・確認",
            (Self::Ko, RecommendationId::DisableFaultyLaunchAgent) => "관련 사용자 LaunchAgent 비활성화",
            (Self::Es, RecommendationId::DisableFaultyLaunchAgent) => "Desactivar LaunchAgent asociado",

            (Self::En, RecommendationId::InspectSystemDaemonErrorBurst) => "Monitor system daemon (do not kill)",
            (Self::ZhCn, RecommendationId::InspectSystemDaemonErrorBurst) => "观察系统守护进程（切勿强杀）",
            (Self::Ja, RecommendationId::InspectSystemDaemonErrorBurst) => "システムデーモンを様子見（強制終了不可）",
            (Self::Ko, RecommendationId::InspectSystemDaemonErrorBurst) => "시스템 데몬 관찰 (강제 종료 금지)",
            (Self::Es, RecommendationId::InspectSystemDaemonErrorBurst) => "Vigilar demonio (no forzar cierre)",

            (Self::En, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "Free disk space or thin snapshots",
            (Self::ZhCn, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "清理磁盘空间或瘦身本地快照",
            (Self::Ja, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "空き容量確保またはスナップショット削減",
            (Self::Ko, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "디스크 공간 확보 및 스냅샷 정리",
            (Self::Es, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "Liberar espacio o reducir instantáneas",
        }
    }

    pub fn recommendation_steps(self, id: RecommendationId) -> &'static str {
        match (self, id) {
            (Self::En, RecommendationId::InspectOrQuitHighCpu) => "Check active tasks inside the app. Quit cleanly, or Force Quit only if unresponsive.",
            (Self::ZhCn, RecommendationId::InspectOrQuitHighCpu) => "先查看应用是否正在执行重任务；如已卡死，可安全退出（无响应再强制退出）。",
            (Self::Ja, RecommendationId::InspectOrQuitHighCpu) => "処理状況を確認し、応答がない場合のみ強制終了してください。",
            (Self::Ko, RecommendationId::InspectOrQuitHighCpu) => "진행 작업을 확인하고 응답이 없을 때만 강제 종료하세요.",
            (Self::Es, RecommendationId::InspectOrQuitHighCpu) => "Comprueba su actividad y ciérrala solo si no responde.",

            (Self::En, RecommendationId::RestartOrResetHighMemory) => "Close unused documents or restart the app to release leaked memory.",
            (Self::ZhCn, RecommendationId::RestartOrResetHighMemory) => "关闭未使用的文档或重启应用以释放内存；持续增长可清理缓存。",
            (Self::Ja, RecommendationId::RestartOrResetHighMemory) => "不要な文書を閉じて再起動するか、キャッシュを整理してください。",
            (Self::Ko, RecommendationId::RestartOrResetHighMemory) => "문서를 닫고 앱을 재시작하거나 캐시를 정리하세요.",
            (Self::Es, RecommendationId::RestartOrResetHighMemory) => "Cierra documentos o reinicia la app para liberar memoria.",

            (Self::En, RecommendationId::InspectZombieParent) => "Zombie processes wait on their parent (PPID). Restart the parent app to clear it.",
            (Self::ZhCn, RecommendationId::InspectZombieParent) => "僵尸进程不占资源，重启其父进程（PPID）即可回收。",
            (Self::Ja, RecommendationId::InspectZombieParent) => "ゾンビは親プロセス(PPID)の回収待ちです。親を再起動してください。",
            (Self::Ko, RecommendationId::InspectZombieParent) => "좀비는 부모(PPID) 종료 대기 상태입니다. 부모 앱을 재시작하세요.",
            (Self::Es, RecommendationId::InspectZombieParent) => "Reinicia la app padre (PPID) para liberar el proceso zombi.",

            (Self::En, RecommendationId::CheckDiskOrNetworkForHang) => "Uninterruptible sleep (U) usually means blocked disk or network I/O.",
            (Self::ZhCn, RecommendationId::CheckDiskOrNetworkForHang) => "不可中断睡眠（U）通常由外置盘或网络卷 I/O 阻塞引起，请先排查连接。",
            (Self::Ja, RecommendationId::CheckDiskOrNetworkForHang) => "U状態はディスクやネットワークI/O待ちが原因です。接続を確認してください。",
            (Self::Ko, RecommendationId::CheckDiskOrNetworkForHang) => "U 상태는 디스크나 네트워크 I/O 지연입니다. 연결을 확인하세요.",
            (Self::Es, RecommendationId::CheckDiskOrNetworkForHang) => "El estado U suele indicar bloqueo de disco o red.",

            (Self::En, RecommendationId::SpotlightReindexHint) => "Add target/node_modules build folders to Spotlight Privacy if indexing loops.",
            (Self::ZhCn, RecommendationId::SpotlightReindexHint) => "大型构建后 Spotlight 会短暂飙高；若反复触发，可将构建目录加入聚焦隐私排除。",
            (Self::Ja, RecommendationId::SpotlightReindexHint) => "索引ループ時は target や node_modules を Spotlight プライバシーに追加してください。",
            (Self::Ko, RecommendationId::SpotlightReindexHint) => "인덱싱이 반복되면 빌드 폴더를 Spotlight 개인정보 제외에 추가하세요.",
            (Self::Es, RecommendationId::SpotlightReindexHint) => "Añade carpetas de compilación a Privacidad de Spotlight.",

            (Self::En, RecommendationId::ClearAppCachesOrReset) => "Run Cleanup to clear stale caches via Trash, or reset app data in Applications.",
            (Self::ZhCn, RecommendationId::ClearAppCachesOrReset) => "打开“垃圾清理”安全移至废纸篓，或在“应用程序”中重置该应用缓存。",
            (Self::Ja, RecommendationId::ClearAppCachesOrReset) => "「クリーンアップ」でキャッシュ削除するか「アプリ」で設定を初期化してください。",
            (Self::Ko, RecommendationId::ClearAppCachesOrReset) => "‘정리’에서 캐시를 비우거나 ‘응용 프로그램’에서 초기화하세요.",
            (Self::Es, RecommendationId::ClearAppCachesOrReset) => "Usa Limpieza o restablece la caché desde Aplicaciones.",

            (Self::En, RecommendationId::CheckCrashLogsAndUpdateApp) => "Reveal the report, update the app, or reset its preferences/caches in Applications.",
            (Self::ZhCn, RecommendationId::CheckCrashLogsAndUpdateApp) => "可先定位报告文件，升级应用版本或在“应用程序”中清理其缓存/配置。",
            (Self::Ja, RecommendationId::CheckCrashLogsAndUpdateApp) => "レポートを確認し、アプリ更新またはキャッシュ初期化を試してください。",
            (Self::Ko, RecommendationId::CheckCrashLogsAndUpdateApp) => "리포트를 확인하고 앱을 업데이트하거나 캐시를 초기화하세요.",
            (Self::Es, RecommendationId::CheckCrashLogsAndUpdateApp) => "Revisa el informe, actualiza la app o restablece su caché.",

            (Self::En, RecommendationId::ReduceOpenTabsOrHelpers) => "Browser/Electron renderer helpers grow fast. Close idle tabs or heavy extensions.",
            (Self::ZhCn, RecommendationId::ReduceOpenTabsOrHelpers) => "浏览器和 Electron 渲染进程容易累积占用，建议关闭闲置标签页或异常扩展。",
            (Self::Ja, RecommendationId::ReduceOpenTabsOrHelpers) => "不要なタブや拡張機能を閉じると CPU・メモリを大幅に減らせます。",
            (Self::Ko, RecommendationId::ReduceOpenTabsOrHelpers) => "유휴 탭이나 무거운 확장 프로그램을 닫으면 사용량이 줄어듭니다.",
            (Self::Es, RecommendationId::ReduceOpenTabsOrHelpers) => "Cierra pestañas inactivas o extensiones de alto consumo.",

            (Self::En, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "Jetsam fired under memory pressure. Quit unused heavy apps (do not run purge).",
            (Self::ZhCn, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "系统因内存压力触发 Jetsam；请关闭不用的大型应用（无需强制 purge）。",
            (Self::Ja, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "メモリ不足で Jetsam が発生しました。重いアプリを終了してください。",
            (Self::Ko, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "메모리 부족으로 Jetsam이 발생했습니다. 사용하지 않는 앱을 종료하세요.",
            (Self::Es, RecommendationId::CheckMemoryPressureCloseHeavyApps) => "Jetsam actuó por falta de memoria. Cierra apps que no uses.",

            (Self::En, RecommendationId::DisableFaultyLaunchAgent) => "Open LaunchAgents & Maintenance to disable this background item if unused.",
            (Self::ZhCn, RecommendationId::DisableFaultyLaunchAgent) => "若不再需要该后台组件，可前往“启动代理与维护”将其安全禁用。",
            (Self::Ja, RecommendationId::DisableFaultyLaunchAgent) => "不要な場合は「起動エージェントと保守」から安全に無効化できます。",
            (Self::Ko, RecommendationId::DisableFaultyLaunchAgent) => "불필요하다면 ‘실행 에이전트 및 유지관리’에서 안전하게 끄세요.",
            (Self::Es, RecommendationId::DisableFaultyLaunchAgent) => "Ve a LaunchAgents y Mantenimiento para desactivarlo.",

            (Self::En, RecommendationId::InspectSystemDaemonErrorBurst) => "Short bursts are often transient. Do not kill root daemons; reboot or update macOS if persistent.",
            (Self::ZhCn, RecommendationId::InspectSystemDaemonErrorBurst) => "系统守护进程的短暂报错多为正常波动，切勿强制结束；若持续刷屏请重启或更新 macOS。",
            (Self::Ja, RecommendationId::InspectSystemDaemonErrorBurst) => "一時的なエラーは問題ないことが多いです。継続時は再起動や OS 更新を行ってください。",
            (Self::Ko, RecommendationId::InspectSystemDaemonErrorBurst) => "일시적 오류는 흔합니다. 지속되면 재시동하거나 macOS를 업데이트하세요.",
            (Self::Es, RecommendationId::InspectSystemDaemonErrorBurst) => "Suelen ser transitorios. Si persisten, reinicia o actualiza macOS.",

            (Self::En, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "Run Cleanup or thin local Time Machine snapshots in LaunchAgents & Maintenance.",
            (Self::ZhCn, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "运行“垃圾清理”或在“启动代理与维护”中瘦身本地 Time Machine 快照。",
            (Self::Ja, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "「クリーンアップ」またはスナップショット削減で空き容量を確保してください。",
            (Self::Ko, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "‘정리’ 또는 로컬 스냅샷 정리로 여유 공간을 확보하세요.",
            (Self::Es, RecommendationId::ThinSnapshotsOrFreeDiskSpace) => "Ejecuta Limpieza o reduce instantáneas locales de APFS.",
        }
    }

    pub fn fmt_status_monitor_done(self, procs: usize, logs: usize, ms: u64) -> String {
        match self {
            Self::En => format!("Monitor: {procs} abnormal process(es), {logs} error log group(s) ({ms} ms)."),
            Self::ZhCn => format!("监控完成：{procs} 个异常进程，{logs} 组错误日志（{ms} ms）。"),
            Self::Ja => format!("監視完了：異常プロセス {procs} 件・エラーログ {logs} 件（{ms} ms）。"),
            Self::Ko => format!("모니터링 완료: 이상 프로세스 {procs}개, 오류 로그 {logs}건 ({ms} ms)."),
            Self::Es => format!("Monitor: {procs} proceso(s) anómalo(s), {logs} registro(s) ({ms} ms)."),
        }
    }

    pub fn fmt_confirm_terminate_title(self, force: bool, name: &str) -> String {
        match (self, force) {
            (Self::En, false) => format!("Quit {name}?"),
            (Self::En, true) => format!("Force Quit {name}?"),
            (Self::ZhCn, false) => format!("退出 {name}？"),
            (Self::ZhCn, true) => format!("强制退出 {name}？"),
            (Self::Ja, false) => format!("{name} を終了しますか？"),
            (Self::Ja, true) => format!("{name} を強制終了しますか？"),
            (Self::Ko, false) => format!("{name}을(를) 종료하시겠습니까?"),
            (Self::Ko, true) => format!("{name}을(를) 강제 종료하시겠습니까?"),
            (Self::Es, false) => format!("¿Salir de {name}?"),
            (Self::Es, true) => format!("¿Forzar salida de {name}?"),
        }
    }

    pub fn fmt_confirm_terminate_summary(self, force: bool, name: &str, pid: i32, detail: &str) -> String {
        match (self, force) {
            (Self::En, false) => format!("Send SIGTERM to {name} (PID {pid}) so it can close cleanly. {detail}"),
            (Self::En, true) => format!("Send SIGKILL to {name} (PID {pid}). Unsaved work in this app may be lost. {detail}"),
            (Self::ZhCn, false) => format!("向 {name}（PID {pid}）发送 SIGTERM 以安全退出。{detail}"),
            (Self::ZhCn, true) => format!("向 {name}（PID {pid}）发送 SIGKILL。未保存的内容可能会丢失。{detail}"),
            (Self::Ja, false) => format!("{name}（PID {pid}）に SIGTERM を送信して終了します。{detail}"),
            (Self::Ja, true) => format!("{name}（PID {pid}）に SIGKILL を送信します。未保存の内容は失われます。{detail}"),
            (Self::Ko, false) => format!("{name} (PID {pid})에 SIGTERM을 보내 정상 종료합니다. {detail}"),
            (Self::Ko, true) => format!("{name} (PID {pid})에 SIGKILL을 보냅니다. 저장되지 않은 작업이 손실됩니다. {detail}"),
            (Self::Es, false) => format!("Enviar SIGTERM a {name} (PID {pid}) para cerrarla limpiamente. {detail}"),
            (Self::Es, true) => format!("Enviar SIGKILL a {name} (PID {pid}). Puede perderse trabajo sin guardar. {detail}"),
        }
    }

    pub fn fmt_busy_terminate_process(self, force: bool, name: &str) -> String {
        match (self, force) {
            (Self::En, false) => format!("Quitting {name}..."),
            (Self::En, true) => format!("Force quitting {name}..."),
            (Self::ZhCn, false) => format!("正在退出 {name}..."),
            (Self::ZhCn, true) => format!("正在强制退出 {name}..."),
            (Self::Ja, false) => format!("{name} を終了しています..."),
            (Self::Ja, true) => format!("{name} を強制終了しています..."),
            (Self::Ko, false) => format!("{name} 종료 중..."),
            (Self::Ko, true) => format!("{name} 강제 종료 중..."),
            (Self::Es, false) => format!("Cerrando {name}..."),
            (Self::Es, true) => format!("Forzando cierre de {name}..."),
        }
    }

    pub fn fmt_status_process_terminated(self, force: bool, name: &str, pid: i32) -> String {
        match (self, force) {
            (Self::En, false) => format!("Sent SIGTERM to {name} (PID {pid})."),
            (Self::En, true) => format!("Sent SIGKILL to {name} (PID {pid})."),
            (Self::ZhCn, false) => format!("已向 {name}（PID {pid}）发送退出信号（SIGTERM）。"),
            (Self::ZhCn, true) => format!("已向 {name}（PID {pid}）发送强制退出信号（SIGKILL）。"),
            (Self::Ja, false) => format!("{name}（PID {pid}）に SIGTERM を送信しました。"),
            (Self::Ja, true) => format!("{name}（PID {pid}）に SIGKILL を送信しました。"),
            (Self::Ko, false) => format!("{name} (PID {pid})에 SIGTERM을 전송했습니다."),
            (Self::Ko, true) => format!("{name} (PID {pid})에 SIGKILL을 전송했습니다."),
            (Self::Es, false) => format!("SIGTERM enviado a {name} (PID {pid})."),
            (Self::Es, true) => format!("SIGKILL enviado a {name} (PID {pid})."),
        }
    }

    pub fn fmt_perf_monitor_meta(self, scanned: usize, diag: usize, log_events: u64, mins: u32) -> String {
        match self {
            Self::En => format!("{scanned} procs • {diag} reports • {log_events} logs ({mins}m)"),
            Self::ZhCn => format!("{scanned} 进程 • {diag} 报告 • {log_events} 日志（{mins}m）"),
            Self::Ja => format!("{scanned} プロセス • {diag} レポート • {log_events} ログ（{mins}分）"),
            Self::Ko => format!("프로세스 {scanned} • 리포트 {diag} • 로그 {log_events} ({mins}분)"),
            Self::Es => format!("{scanned} procs • {diag} inf. • {log_events} logs ({mins}m)"),
        }
    }

    pub fn fmt_sc_tile_perf_alerts(self, crit: usize, warn: usize) -> String {
        match self {
            Self::En => format!("{crit} critical • {warn} warning"),
            Self::ZhCn => format!("{crit} 严重 • {warn} 警告"),
            Self::Ja => format!("重大 {crit} 件 • 警告 {warn} 件"),
            Self::Ko => format!("심각 {crit}건 • 경고 {warn}건"),
            Self::Es => format!("{crit} crítico(s) • {warn} aviso(s)"),
        }
    }

    pub fn fmt_sc_tile_perf_alerts_sub(self, procs: usize, logs: usize, agents: usize) -> String {
        match self {
            Self::En => format!("{procs} abnormal proc(s) • {logs} log(s) • {agents} agent(s)"),
            Self::ZhCn => format!("{procs} 个异常进程 • {logs} 条日志 • {agents} 个代理"),
            Self::Ja => format!("異常 {procs} • ログ {logs} • 項目 {agents}"),
            Self::Ko => format!("이상 {procs} • 로그 {logs} • 에이전트 {agents}"),
            Self::Es => format!("{procs} proc. • {logs} logs • {agents} agentes"),
        }
    }

    pub fn fmt_mon_events_badge(self, count: u64, faults: u64) -> String {
        if faults > 0 {
            match self {
                Self::En => format!("×{count} ({faults} fault)"),
                Self::ZhCn => format!("×{count}（{faults} 故障）"),
                Self::Ja => format!("×{count}（障害 {faults}）"),
                Self::Ko => format!("×{count} (오류 {faults})"),
                Self::Es => format!("×{count} ({faults} fallo)"),
            }
        } else {
            format!("×{count}")
        }
    }

    pub fn fmt_mon_process_summary(
        self,
        proc_item: &ocu_core::monitor::AbnormalProcess,
    ) -> String {
        use ocu_core::monitor::ProcessAnomalyKind;
        let mem = crate::state::format_bytes(proc_item.rss_bytes);
        match proc_item.anomaly {
            ProcessAnomalyKind::Zombie => match self {
                Self::En => format!(
                    "Zombie state ({}) waiting on parent PID {}",
                    proc_item.state, proc_item.ppid
                ),
                Self::ZhCn => format!(
                    "僵尸状态（{}），等待父进程 PID {} 回收",
                    proc_item.state, proc_item.ppid
                ),
                Self::Ja => format!(
                    "ゾンビ状態（{}）、親プロセス PID {} の回収待ち",
                    proc_item.state, proc_item.ppid
                ),
                Self::Ko => format!(
                    "좀비 상태 ({}) — 부모 프로세스 PID {} 대기 중",
                    proc_item.state, proc_item.ppid
                ),
                Self::Es => format!(
                    "Estado zombi ({}) esperando al proceso padre PID {}",
                    proc_item.state, proc_item.ppid
                ),
            },
            ProcessAnomalyKind::UninterruptibleHang => match self {
                Self::En => format!("Uninterruptible I/O wait (state {})", proc_item.state),
                Self::ZhCn => format!("不可中断 I/O 等待（状态 {}）", proc_item.state),
                Self::Ja => format!("割り込み不可の I/O 待機（状態 {}）", proc_item.state),
                Self::Ko => format!("인터럽트 불가 I/O 대기 (상태 {})", proc_item.state),
                Self::Es => format!("Espera de E/S ininterrumpible (estado {})", proc_item.state),
            },
            ProcessAnomalyKind::HighCpu => {
                format!("CPU {:.1}% • RAM {mem}", proc_item.cpu_percent)
            }
            ProcessAnomalyKind::HighMemory => format!(
                "RAM {mem} ({:.1}%) • CPU {:.1}%",
                proc_item.memory_percent, proc_item.cpu_percent
            ),
            ProcessAnomalyKind::ErrorStorm => {
                let c = proc_item.recent_crash_count;
                let e = proc_item.recent_error_count;
                if c > 0 && e > 0 {
                    match self {
                        Self::En => format!("{c} crash/hang report(s) and {e} recent error/fault log(s)"),
                        Self::ZhCn => format!("{c} 份崩溃/卡死报告，{e} 条近期错误/故障日志"),
                        Self::Ja => format!("クラッシュ/応答なし {c} 件・最近のエラー/障害 {e} 件"),
                        Self::Ko => format!("충돌/응답 없음 {c}건 · 최근 오류/장애 로그 {e}건"),
                        Self::Es => format!("{c} informe(s) de fallo/bloqueo y {e} registro(s) de error"),
                    }
                } else if c > 0 {
                    match self {
                        Self::En => format!("{c} recent crash/hang report(s)"),
                        Self::ZhCn => format!("{c} 份近期崩溃/卡死报告"),
                        Self::Ja => format!("最近のクラッシュ/応答なし {c} 件"),
                        Self::Ko => format!("최근 충돌/응답 없음 보고서 {c}건"),
                        Self::Es => format!("{c} informe(s) reciente(s) de fallo/bloqueo"),
                    }
                } else {
                    match self {
                        Self::En => format!("{e} recent error/fault log(s)"),
                        Self::ZhCn => format!("{e} 条近期错误/故障日志"),
                        Self::Ja => format!("最近のエラー/障害ログ {e} 件"),
                        Self::Ko => format!("최근 오류/장애 로그 {e}건"),
                        Self::Es => format!("{e} registro(s) reciente(s) de error/fallo"),
                    }
                }
            }
        }
    }

    pub fn fmt_confirm_title_smart(self, mode: ExecutionMode) -> String {
        let m = self.mode_display(mode);
        match self {
            Self::En => format!("Confirm Smart Cleanup ({m})"),
            Self::ZhCn => format!("确认智能清理（{m}）"),
            Self::Ja => format!("クリーンアップの確認（{m}）"),
            Self::Ko => format!("정리 확인 ({m})"),
            Self::Es => format!("Confirmar limpieza ({m})"),
        }
    }

    pub fn fmt_confirm_summary_smart(
        self,
        mode: ExecutionMode,
        eligible: usize,
        size: &str,
        skipped_perm_only: usize,
    ) -> String {
        let mut s = match (self, mode) {
            (Self::En, ExecutionMode::DryRun) => {
                format!("Simulate cleaning {eligible} item(s) totaling {size} (APFS allocated).")
            }
            (Self::En, ExecutionMode::Trash) => {
                format!("Move to Trash {eligible} item(s) totaling {size} (APFS allocated).")
            }
            (Self::En, ExecutionMode::Permanent) => {
                format!("Permanently delete {eligible} item(s) totaling {size} (APFS allocated).")
            }
            (Self::ZhCn, ExecutionMode::DryRun) => {
                format!("模拟清理 {eligible} 项，共 {size}（APFS 已分配）。")
            }
            (Self::ZhCn, ExecutionMode::Trash) => {
                format!("将 {eligible} 项移至废纸篓，共 {size}（APFS 已分配）。")
            }
            (Self::ZhCn, ExecutionMode::Permanent) => {
                format!("永久删除 {eligible} 项，共 {size}（APFS 已分配）。")
            }
            (Self::Ja, ExecutionMode::DryRun) => {
                format!("{eligible} 件（{size}、APFS 割当）の削除をシミュレーションします。")
            }
            (Self::Ja, ExecutionMode::Trash) => {
                format!("{eligible} 件（{size}、APFS 割当）をゴミ箱へ移動します。")
            }
            (Self::Ja, ExecutionMode::Permanent) => {
                format!("{eligible} 件（{size}、APFS 割当）を完全に削除します。")
            }
            (Self::Ko, ExecutionMode::DryRun) => {
                format!("{eligible}개 항목({size}, APFS 할당) 정리를 시뮬레이션합니다.")
            }
            (Self::Ko, ExecutionMode::Trash) => {
                format!("{eligible}개 항목({size}, APFS 할당)을 휴지통으로 이동합니다.")
            }
            (Self::Ko, ExecutionMode::Permanent) => {
                format!("{eligible}개 항목({size}, APFS 할당)을 영구 삭제합니다.")
            }
            (Self::Es, ExecutionMode::DryRun) => {
                format!("Simular limpieza de {eligible} elemento(s), {size} (APFS asignado).")
            }
            (Self::Es, ExecutionMode::Trash) => {
                format!("Mover a la Papelera {eligible} elemento(s), {size} (APFS asignado).")
            }
            (Self::Es, ExecutionMode::Permanent) => {
                format!("Eliminar permanentemente {eligible} elemento(s), {size} (APFS asignado).")
            }
        };
        if skipped_perm_only > 0 {
            let skip = match self {
                Self::En => format!(" Skipping {skipped_perm_only} permanent-only item(s) in Trash mode."),
                Self::ZhCn => format!(" 已在废纸篓模式下跳过 {skipped_perm_only} 个仅限永久删除的项。"),
                Self::Ja => format!(" ゴミ箱モードのため完全削除専用 {skipped_perm_only} 件をスキップします。"),
                Self::Ko => format!(" 휴지통 모드에서 영구 삭제 전용 {skipped_perm_only}개를 건너뜁니다."),
                Self::Es => format!(" Se omiten {skipped_perm_only} elemento(s) de eliminación permanente."),
            };
            s.push_str(&skip);
        }
        s
    }

    pub fn fmt_confirm_app_title(self, reset_only: bool, name: &str, mode: ExecutionMode) -> String {
        let m = self.mode_display(mode);
        match (self, reset_only) {
            (Self::En, true) => format!("Reset {name} ({m})"),
            (Self::En, false) => format!("Uninstall {name} ({m})"),
            (Self::ZhCn, true) => format!("重置 {name}（{m}）"),
            (Self::ZhCn, false) => format!("卸载 {name}（{m}）"),
            (Self::Ja, true) => format!("{name} をリセット（{m}）"),
            (Self::Ja, false) => format!("{name} をアンインストール（{m}）"),
            (Self::Ko, true) => format!("{name} 초기화 ({m})"),
            (Self::Ko, false) => format!("{name} 제거 ({m})"),
            (Self::Es, true) => format!("Restablecer {name} ({m})"),
            (Self::Es, false) => format!("Desinstalar {name} ({m})"),
        }
    }

    pub fn fmt_confirm_app_summary(
        self,
        reset_only: bool,
        name: &str,
        count: usize,
        size: &str,
        kept_shared: usize,
    ) -> String {
        let mut s = match (self, reset_only) {
            (Self::En, true) => format!("Reset {name} ({count} deletable footprint item(s), {size})."),
            (Self::En, false) => format!("Uninstall {name} ({count} deletable footprint item(s), {size})."),
            (Self::ZhCn, true) => format!("重置 {name}（{count} 个可删除项，{size}）。"),
            (Self::ZhCn, false) => format!("卸载 {name}（{count} 个可删除项，{size}）。"),
            (Self::Ja, true) => format!("{name} をリセット（削除可能 {count} 件、{size}）。"),
            (Self::Ja, false) => format!("{name} をアンインストール（削除可能 {count} 件、{size}）。"),
            (Self::Ko, true) => format!("{name} 초기화 (삭제 가능 {count}개, {size})."),
            (Self::Ko, false) => format!("{name} 제거 (삭제 가능 {count}개, {size})."),
            (Self::Es, true) => format!("Restablecer {name} ({count} elemento(s) eliminables, {size})."),
            (Self::Es, false) => format!("Desinstalar {name} ({count} elemento(s) eliminables, {size})."),
        };
        if kept_shared > 0 {
            let extra = match self {
                Self::En => format!(" Keeping {kept_shared} shared Team-ID Group Container(s)."),
                Self::ZhCn => format!(" 保留 {kept_shared} 个共享 Team-ID 组容器。"),
                Self::Ja => format!(" 共有 Team-ID グループコンテナ {kept_shared} 件を保持します。"),
                Self::Ko => format!(" 공유 Team-ID 그룹 컨테이너 {kept_shared}개를 보존합니다."),
                Self::Es => format!(" Conservando {kept_shared} contenedor(es) Team-ID compartido(s)."),
            };
            s.push_str(&extra);
        }
        s
    }

    pub fn fmt_confirm_toggle_agent_title(self, enable: bool) -> String {
        match (self, enable) {
            (Self::En, true) => "Enable LaunchAgent".to_string(),
            (Self::En, false) => "Disable LaunchAgent".to_string(),
            (Self::ZhCn, true) => "启用 LaunchAgent".to_string(),
            (Self::ZhCn, false) => "禁用 LaunchAgent".to_string(),
            (Self::Ja, true) => "LaunchAgent を有効化".to_string(),
            (Self::Ja, false) => "LaunchAgent を無効化".to_string(),
            (Self::Ko, true) => "LaunchAgent 활성화".to_string(),
            (Self::Ko, false) => "LaunchAgent 비활성화".to_string(),
            (Self::Es, true) => "Activar LaunchAgent".to_string(),
            (Self::Es, false) => "Desactivar LaunchAgent".to_string(),
        }
    }

    pub fn fmt_confirm_toggle_agent_summary(self, enable: bool, label: &str, cmd: &str) -> String {
        match (self, enable) {
            (Self::En, true) => format!("Enable user LaunchAgent `{label}`. Command: `{cmd}`"),
            (Self::En, false) => format!("Disable user LaunchAgent `{label}`. Command: `{cmd}`"),
            (Self::ZhCn, true) => format!("启用用户 LaunchAgent `{label}`。命令：`{cmd}`"),
            (Self::ZhCn, false) => format!("禁用用户 LaunchAgent `{label}`。命令：`{cmd}`"),
            (Self::Ja, true) => format!("ユーザー LaunchAgent `{label}` を有効化します。コマンド: `{cmd}`"),
            (Self::Ja, false) => format!("ユーザー LaunchAgent `{label}` を無効化します。コマンド: `{cmd}`"),
            (Self::Ko, true) => format!("사용자 LaunchAgent `{label}` 활성화. 명령: `{cmd}`"),
            (Self::Ko, false) => format!("사용자 LaunchAgent `{label}` 비활성화. 명령: `{cmd}`"),
            (Self::Es, true) => format!("Activar LaunchAgent de usuario `{label}`. Comando: `{cmd}`"),
            (Self::Es, false) => format!("Desactivar LaunchAgent de usuario `{label}`. Comando: `{cmd}`"),
        }
    }

    pub fn fmt_status_sys_app_protected(self, name: &str) -> String {
        match self {
            Self::En => format!("{name} is protected by macOS/SIP (Uninstall & Reset disabled)."),
            Self::ZhCn => format!("{name} 受 macOS/SIP 保护（已禁用卸载与重置）。"),
            Self::Ja => format!("{name} は macOS/SIP で保護されています（アンインストール・リセット無効）。"),
            Self::Ko => format!("{name}은(는) macOS/SIP로 보호됩니다 (제거 및 초기화 비활성)."),
            Self::Es => format!("{name} está protegida por macOS/SIP (desinstalar/restablecer desactivado)."),
        }
    }

    pub fn fmt_status_loading_footprint(self, name: &str) -> String {
        match self {
            Self::En => format!("Loading footprint for {name}…"),
            Self::ZhCn => format!("正在读取 {name} 的占用明细…"),
            Self::Ja => format!("{name} の使用状況を読み込み中…"),
            Self::Ko => format!("{name} 파일 구성 불러오는 중…"),
            Self::Es => format!("Cargando huella de {name}…"),
        }
    }

    pub fn fmt_status_analyzing(self, path: &str) -> String {
        match self {
            Self::En => format!("Analyzing {path}…"),
            Self::ZhCn => format!("正在分析 {path}…"),
            Self::Ja => format!("{path} を解析中…"),
            Self::Ko => format!("{path} 분석 중…"),
            Self::Es => format!("Analizando {path}…"),
        }
    }

    pub fn fmt_status_scanning_large(self, path: &str) -> String {
        match self {
            Self::En => format!("Scanning large files in {path}…"),
            Self::ZhCn => format!("正在 {path} 中扫描大文件…"),
            Self::Ja => format!("{path} の大きなファイルをスキャン中…"),
            Self::Ko => format!("{path} 대용량 파일 스캔 중…"),
            Self::Es => format!("Escaneando archivos grandes en {path}…"),
        }
    }

    pub fn fmt_status_scanning_dupes(self, path: &str) -> String {
        match self {
            Self::En => format!("Scanning duplicates in {path}…"),
            Self::ZhCn => format!("正在 {path} 中扫描重复文件…"),
            Self::Ja => format!("{path} の重複ファイルをスキャン中…"),
            Self::Ko => format!("{path} 중복 파일 스캔 중…"),
            Self::Es => format!("Escaneando duplicados en {path}…"),
        }
    }

    pub fn fmt_status_smart_scan_done(
        self,
        cands: usize,
        size: &str,
        ms: u64,
        running: usize,
        perms: usize,
    ) -> String {
        match self {
            Self::En => format!(
                "Smart Scan found {cands} candidate(s) ({size}) in {ms} ms (skipped: {running} running, {perms} permission)."
            ),
            Self::ZhCn => format!(
                "扫描发现 {cands} 个候选项（{size}），耗时 {ms} ms（跳过：{running} 运行中，{perms} 权限不足）。"
            ),
            Self::Ja => format!(
                "{cands} 件の候補（{size}）を {ms} ms で検出（スキップ: 実行中 {running}、権限 {perms}）。"
            ),
            Self::Ko => format!(
                "후보 {cands}개({size}) 발견, {ms} ms 소요 (건너뜀: 실행 중 {running}, 권한 {perms})."
            ),
            Self::Es => format!(
                "Escaneo: {cands} candidato(s) ({size}) en {ms} ms (omitidos: {running} en ejecución, {perms} permisos)."
            ),
        }
    }

    pub fn fmt_status_apps_loaded(self, apps: usize, orphans: usize) -> String {
        match self {
            Self::En => format!("Indexed {apps} installed app(s) and {orphans} orphaned leftover(s)."),
            Self::ZhCn => format!("已索引 {apps} 个应用和 {orphans} 个残留项。"),
            Self::Ja => format!("{apps} 個のアプリと {orphans} 件の残留項目を索引化しました。"),
            Self::Ko => format!("앱 {apps}개와 잔여물 {orphans}개를 색인했습니다."),
            Self::Es => format!("Se indexaron {apps} app(s) y {orphans} resto(s) huérfano(s)."),
        }
    }

    pub fn fmt_status_disk_analyzed(self, total: &str, dirs: u64, ms: u64) -> String {
        let d = format_count(dirs);
        let t = format_count(ms);
        match self {
            Self::En => format!("Analyzed {total} across {d} directories in {t} ms."),
            Self::ZhCn => format!("已分析 {d} 个目录，共 {total}，耗时 {t} ms。"),
            Self::Ja => format!("{d} フォルダ・合計 {total} を {t} ms で解析しました。"),
            Self::Ko => format!("{d}개 폴더, 총 {total} 분석 완료 ({t} ms)."),
            Self::Es => format!("Analizados {total} en {d} carpetas en {t} ms."),
        }
    }

    pub fn fmt_status_large_done(self, count: usize, total: &str) -> String {
        match self {
            Self::En => format!("Found {count} large file(s) totaling {total}."),
            Self::ZhCn => format!("找到 {count} 个大文件，共 {total}。"),
            Self::Ja => format!("{count} 件の大きなファイル（計 {total}）が見つかりました。"),
            Self::Ko => format!("대용량 파일 {count}개(총 {total})를 찾았습니다."),
            Self::Es => format!("Se encontraron {count} archivo(s) grande(s) ({total})."),
        }
    }

    pub fn fmt_status_dupes_done(self, groups: usize, extra: u64, reclaim: &str, ms: u64) -> String {
        match self {
            Self::En => format!(
                "Found {groups} duplicate group(s) ({extra} extra copy/copies, {reclaim} reclaimable) in {ms} ms."
            ),
            Self::ZhCn => format!(
                "找到 {groups} 组重复文件（{extra} 份多余副本，可释放 {reclaim}），耗时 {ms} ms。"
            ),
            Self::Ja => format!(
                "{groups} グループの重複（余剰 {extra} 件、解放可能 {reclaim}）を {ms} ms で検出しました。"
            ),
            Self::Ko => format!(
                "중복 {groups}그룹(추가 사본 {extra}개, 확보 가능 {reclaim}) 발견 ({ms} ms)."
            ),
            Self::Es => format!(
                "{groups} grupo(s) duplicado(s) ({extra} copia(s) extra, {reclaim} recuperables) en {ms} ms."
            ),
        }
    }

    pub fn fmt_status_doctor_done(self, macos: &str, arch: &str, fda: bool, snaps: usize) -> String {
        match self {
            Self::En => format!(
                "Doctor complete: macOS {macos} ({arch}), FDA {}, {snaps} local snapshot(s).",
                if fda { "granted" } else { "not granted" }
            ),
            Self::ZhCn => format!(
                "系统诊断完成：macOS {macos} ({arch})，FDA {}，{snaps} 个本地快照。",
                if fda { "已授权" } else { "受限" }
            ),
            Self::Ja => format!(
                "診断完了: macOS {macos} ({arch})、FDA {}、ローカルスナップショット {snaps} 件。",
                if fda { "許可済み" } else { "未許可" }
            ),
            Self::Ko => format!(
                "진단 완료: macOS {macos} ({arch}), FDA {}, 로컬 스냅샷 {snaps}개.",
                if fda { "허용됨" } else { "제한됨" }
            ),
            Self::Es => format!(
                "Diagnóstico: macOS {macos} ({arch}), FDA {}, {snaps} instantánea(s).",
                if fda { "concedido" } else { "limitado" }
            ),
        }
    }

    pub fn fmt_status_tx_loaded(self, count: usize) -> String {
        match self {
            Self::En => format!("Loaded {count} audit transaction(s)."),
            Self::ZhCn => format!("已加载 {count} 条审计事务。"),
            Self::Ja => format!("{count} 件の監査トランザクションを読み込みました。"),
            Self::Ko => format!("감사 트랜잭션 {count}건을 불러왔습니다."),
            Self::Es => format!("Se cargaron {count} transacción(es) de auditoría."),
        }
    }

    pub fn fmt_status_agents_loaded(self, count: usize) -> String {
        let c = format_count(count as u64);
        match self {
            Self::En => format!("Loaded {c} LaunchAgent(s)."),
            Self::ZhCn => format!("已加载 {c} 个 LaunchAgent。"),
            Self::Ja => format!("{c} 件の LaunchAgent を読み込みました。"),
            Self::Ko => format!("LaunchAgent {c}개를 불러왔습니다."),
            Self::Es => format!("Se cargaron {c} LaunchAgent(s)."),
        }
    }

    pub fn fmt_status_mode_switched(self, mode: ExecutionMode) -> String {
        let m = self.mode_display(mode);
        match self {
            Self::En => format!("Delete mode set to {m}."),
            Self::ZhCn => format!("删除模式已切换为：{m}。"),
            Self::Ja => format!("削除モードを「{m}」に変更しました。"),
            Self::Ko => format!("삭제 모드가 '{m}'(으)로 변경되었습니다."),
            Self::Es => format!("Modo de eliminación: {m}."),
        }
    }

    pub fn fmt_status_copied(self, what: &str) -> String {
        match self {
            Self::En => format!("Copied to clipboard: {what}"),
            Self::ZhCn => format!("已复制到剪贴板：{what}"),
            Self::Ja => format!("クリップボードにコピーしました: {what}"),
            Self::Ko => format!("클립보드에 복사됨: {what}"),
            Self::Es => format!("Copiado al portapapeles: {what}"),
        }
    }

    pub fn fmt_confirm_orphans_title(self, mode: ExecutionMode) -> String {
        let m = self.mode_display(mode);
        match self {
            Self::En => format!("Clean Orphaned Leftovers ({m})"),
            Self::ZhCn => format!("清理残留文件（{m}）"),
            Self::Ja => format!("残留データの削除（{m}）"),
            Self::Ko => format!("잔여 파일 정리 ({m})"),
            Self::Es => format!("Limpiar restos huérfanos ({m})"),
        }
    }

    pub fn fmt_confirm_orphans_summary(self, count: usize, size: &str) -> String {
        let risk = self.t().tier_risky;
        match self {
            Self::En => format!("Remove {count} orphaned leftover item(s) [{risk}] totaling {size}."),
            Self::ZhCn => format!("移除 {count} 个残留项 [{risk}]，共 {size}。"),
            Self::Ja => format!("残留データ {count} 件 [{risk}]（合計 {size}）を削除します。"),
            Self::Ko => format!("잔여 항목 {count}개 [{risk}] (총 {size})를 제거합니다."),
            Self::Es => format!("Eliminar {count} resto(s) huérfano(s) [{risk}], {size} en total."),
        }
    }

    pub fn fmt_confirm_space_title(self, mode: ExecutionMode) -> String {
        let m = self.mode_display(mode);
        match self {
            Self::En => format!("Space Lens Remove ({m})"),
            Self::ZhCn => format!("空间透镜移除（{m}）"),
            Self::Ja => format!("スペースレンズ削除（{m}）"),
            Self::Ko => format!("스페이스 렌즈 제거 ({m})"),
            Self::Es => format!("Eliminar desde Mapa espacial ({m})"),
        }
    }

    pub fn fmt_confirm_space_summary(self, path: &str, size: &str, files: u64) -> String {
        let f = self.fmt_files(files);
        match self {
            Self::En => format!("Remove directory {path} ({size}, {f}) via SafetyGate."),
            Self::ZhCn => format!("通过 SafetyGate 移除目录 {path}（{size}，{f}）。"),
            Self::Ja => format!("SafetyGate 経由でフォルダ {path}（{size}、{f}）を削除します。"),
            Self::Ko => format!("SafetyGate를 통해 폴더 {path} ({size}, {f})를 제거합니다."),
            Self::Es => format!("Eliminar carpeta {path} ({size}, {f}) mediante SafetyGate."),
        }
    }

    pub fn fmt_confirm_large_title(self, mode: ExecutionMode) -> String {
        let m = self.mode_display(mode);
        match self {
            Self::En => format!("Remove Large Files ({m})"),
            Self::ZhCn => format!("移除大文件（{m}）"),
            Self::Ja => format!("大きなファイルの削除（{m}）"),
            Self::Ko => format!("대용량 파일 제거 ({m})"),
            Self::Es => format!("Eliminar archivos grandes ({m})"),
        }
    }

    pub fn fmt_confirm_large_summary(self, count: usize, size: &str) -> String {
        match self {
            Self::En => format!("Remove {count} selected file(s) totaling {size} via SafetyGate."),
            Self::ZhCn => format!("通过 SafetyGate 移除所选 {count} 个文件，共 {size}。"),
            Self::Ja => format!("SafetyGate 経由で選択した {count} 件（合計 {size}）を削除します。"),
            Self::Ko => format!("SafetyGate를 통해 선택한 파일 {count}개(총 {size})를 제거합니다."),
            Self::Es => format!("Eliminar {count} archivo(s) ({size}) mediante SafetyGate."),
        }
    }

    pub fn fmt_confirm_dupes_title(self, mode: ExecutionMode) -> String {
        let m = self.mode_display(mode);
        match self {
            Self::En => format!("Remove Duplicates ({m})"),
            Self::ZhCn => format!("移除重复文件（{m}）"),
            Self::Ja => format!("重複ファイルの削除（{m}）"),
            Self::Ko => format!("중복 파일 제거 ({m})"),
            Self::Es => format!("Eliminar duplicados ({m})"),
        }
    }

    pub fn fmt_confirm_dupes_summary(self, count: usize, size: &str) -> String {
        match self {
            Self::En => format!(
                "Remove {count} duplicate copy/copies (~{size} reclaimable; at least 1 copy kept per group)."
            ),
            Self::ZhCn => format!("移除 {count} 份重复副本（预计可释放 {size}；每组至少保留 1 份）。"),
            Self::Ja => format!("重複コピー {count} 件（約 {size} 解放可能・各グループ最低 1 件保持）を削除します。"),
            Self::Ko => format!("중복 사본 {count}개(약 {size} 확보 가능, 그룹당 최소 1개 유지)를 제거합니다."),
            Self::Es => format!(
                "Eliminar {count} copia(s) duplicada(s) (~{size} recuperables; ≥ 1 copia conservada por grupo)."
            ),
        }
    }

    pub fn fmt_confirm_restore_title(self, tx_id: &str) -> String {
        match self {
            Self::En => format!("Restore Transaction {tx_id}"),
            Self::ZhCn => format!("恢复事务 {tx_id}"),
            Self::Ja => format!("トランザクションを復元: {tx_id}"),
            Self::Ko => format!("트랜잭션 복구: {tx_id}"),
            Self::Es => format!("Restaurar transacción {tx_id}"),
        }
    }

    pub fn fmt_confirm_restore_summary(self, count: usize, tx_id: &str) -> String {
        match self {
            Self::En => format!(
                "Restore {count} trashed item(s) from {tx_id} back to their original paths using RENAME_EXCL (refuses to overwrite existing files)."
            ),
            Self::ZhCn => format!(
                "将 {tx_id} 中的 {count} 项通过 RENAME_EXCL 恢复至原路径（拒绝覆盖现有文件）。"
            ),
            Self::Ja => format!(
                "{tx_id} の {count} 件を RENAME_EXCL で元のパスへ復元します（既存ファイルは上書きしません）。"
            ),
            Self::Ko => format!(
                "{tx_id}의 {count}개 항목을 RENAME_EXCL로 원래 경로에 복구합니다(기존 파일 덮어쓰기 거부)."
            ),
            Self::Es => format!(
                "Restaurar {count} elemento(s) de {tx_id} a su ruta original con RENAME_EXCL (no sobrescribe archivos existentes)."
            ),
        }
    }

    pub fn fmt_confirm_maint_title(self) -> String {
        match self {
            Self::En => "Run macOS Maintenance Action".to_string(),
            Self::ZhCn => "执行 macOS 维护操作".to_string(),
            Self::Ja => "macOS メンテナンスの実行".to_string(),
            Self::Ko => "macOS 유지관리 작업 실행".to_string(),
            Self::Es => "Ejecutar mantenimiento de macOS".to_string(),
        }
    }

    pub fn fmt_confirm_maint_summary(
        self,
        action: MaintenanceAction,
        needs_admin_note: bool,
    ) -> String {
        let desc = self.maintenance_desc(action);
        let cmd = action.preview_command();
        let mut s = match self {
            Self::En => format!("{desc} Command: `{cmd}`"),
            Self::ZhCn => format!("{desc} 命令：`{cmd}`"),
            Self::Ja => format!("{desc} コマンド: `{cmd}`"),
            Self::Ko => format!("{desc} 명령: `{cmd}`"),
            Self::Es => format!("{desc} Comando: `{cmd}`"),
        };
        if needs_admin_note {
            let note = match self {
                Self::En => " Note: this command may require administrator privileges if macOS denies non-root execution.",
                Self::ZhCn => " 注意：若 macOS 拒绝非 root 执行，此命令可能需要管理员权限。",
                Self::Ja => " 注意: 非 root での実行が拒否された場合、管理者権限が必要になります。",
                Self::Ko => " 참고: macOS가 비-root 실행을 거부하면 관리자 권한이 필요할 수 있습니다.",
                Self::Es => " Nota: puede requerir privilegios de administrador si macOS deniega la ejecución sin root.",
            };
            s.push_str(note);
        }
        s
    }

    pub fn fmt_busy_toggle_agent(self, enable: bool, label: &str) -> String {
        match (self, enable) {
            (Self::En, true) => format!("Enabling LaunchAgent {label}…"),
            (Self::En, false) => format!("Disabling LaunchAgent {label}…"),
            (Self::ZhCn, true) => format!("正在启用 LaunchAgent {label}…"),
            (Self::ZhCn, false) => format!("正在禁用 LaunchAgent {label}…"),
            (Self::Ja, true) => format!("LaunchAgent {label} を有効化中…"),
            (Self::Ja, false) => format!("LaunchAgent {label} を無効化中…"),
            (Self::Ko, true) => format!("LaunchAgent {label} 활성화 중…"),
            (Self::Ko, false) => format!("LaunchAgent {label} 비활성화 중…"),
            (Self::Es, true) => format!("Activando LaunchAgent {label}…"),
            (Self::Es, false) => format!("Desactivando LaunchAgent {label}…"),
        }
    }

    pub fn fmt_status_footprint_loaded(self, name: &str, count: usize, size: &str) -> String {
        match self {
            Self::En => format!("Loaded footprint for {name}: {count} item(s), {size} deletable."),
            Self::ZhCn => format!("已加载 {name} 的占用明细：{count} 项，可删除 {size}。"),
            Self::Ja => format!("{name} の構成を読み込みました: {count} 件、削除可能 {size}。"),
            Self::Ko => format!("{name} 구성 불러옴: {count}개 항목, 삭제 가능 {size}."),
            Self::Es => format!("Huella cargada de {name}: {count} elemento(s), {size} eliminables."),
        }
    }

    pub fn fmt_status_tx_records_loaded(self, count: usize, tx_id: &str) -> String {
        match self {
            Self::En => format!("Loaded {count} audit record(s) for {tx_id}."),
            Self::ZhCn => format!("已加载 {tx_id} 的 {count} 条审计记录。"),
            Self::Ja => format!("{tx_id} の監査記録 {count} 件を読み込みました。"),
            Self::Ko => format!("{tx_id}의 감사 기록 {count}건을 불러왔습니다."),
            Self::Es => format!("Se cargaron {count} registro(s) de {tx_id}."),
        }
    }

    pub fn fmt_status_restore_done(
        self,
        dry_run: bool,
        tx_id: &str,
        restored: u64,
        skipped: u64,
        failed: u64,
    ) -> String {
        match (self, dry_run) {
            (Self::En, true) => format!("Dry-run restore {tx_id} finished: {restored} restored, {skipped} skipped, {failed} failed."),
            (Self::En, false) => format!("Restore {tx_id} finished: {restored} restored, {skipped} skipped, {failed} failed."),
            (Self::ZhCn, true) => format!("试运行恢复 {tx_id} 完成：恢复 {restored}，跳过 {skipped}，失败 {failed}。"),
            (Self::ZhCn, false) => format!("恢复 {tx_id} 完成：恢复 {restored}，跳过 {skipped}，失败 {failed}。"),
            (Self::Ja, true) => format!("シミュレーション復元 {tx_id} 完了: 復元 {restored}、スキップ {skipped}、失敗 {failed}。"),
            (Self::Ja, false) => format!("復元 {tx_id} 完了: 復元 {restored}、スキップ {skipped}、失敗 {failed}。"),
            (Self::Ko, true) => format!("모의 복구 {tx_id} 완료: 복구 {restored}, 건너뜀 {skipped}, 실패 {failed}."),
            (Self::Ko, false) => format!("복구 {tx_id} 완료: 복구 {restored}, 건너뜀 {skipped}, 실패 {failed}."),
            (Self::Es, true) => format!("Simulación de restauración {tx_id}: {restored} restaurados, {skipped} omitidos, {failed} fallos."),
            (Self::Es, false) => format!("Restauración {tx_id}: {restored} restaurados, {skipped} omitidos, {failed} fallos."),
        }
    }

    pub fn fmt_status_maintenance_done(self, applied: bool, cmd: &str) -> String {
        match (self, applied) {
            (Self::En, true) => format!("Maintenance succeeded: `{cmd}`."),
            (Self::En, false) => format!("Maintenance preview: `{cmd}`."),
            (Self::ZhCn, true) => format!("维护命令执行成功：`{cmd}`。"),
            (Self::ZhCn, false) => format!("维护命令预览：`{cmd}`。"),
            (Self::Ja, true) => format!("メンテナンス成功: `{cmd}`。"),
            (Self::Ja, false) => format!("メンテナンスプレビュー: `{cmd}`。"),
            (Self::Ko, true) => format!("유지관리 성공: `{cmd}`."),
            (Self::Ko, false) => format!("유지관리 미리보기: `{cmd}`."),
            (Self::Es, true) => format!("Mantenimiento completado: `{cmd}`."),
            (Self::Es, false) => format!("Vista previa de mantenimiento: `{cmd}`."),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fmt_status_execution_done(
        self,
        action_label: &str,
        mode: ExecutionMode,
        reclaimed: &str,
        count: usize,
        errors: u64,
        tx_id: &str,
        skipped_perm_only: usize,
        skipped_blocked: usize,
    ) -> String {
        let m = self.mode_display(mode);
        let mut parts = vec![match self {
            Self::En => format!(
                "{action_label} ({}) completed: {reclaimed} reclaimed across {count} item(s), {errors} error(s) [tx {tx_id}].",
                mode.as_str()
            ),
            Self::ZhCn => format!(
                "{action_label}（{m}）完成：已释放 {reclaimed}（共 {count} 项），{errors} 个错误 [事务 {tx_id}]。"
            ),
            Self::Ja => format!(
                "{action_label}（{m}）完了: {count} 件で {reclaimed} 解放、エラー {errors} 件 [tx {tx_id}]。"
            ),
            Self::Ko => format!(
                "{action_label} ({m}) 완료: {count}개 항목에서 {reclaimed} 확보, 오류 {errors}건 [tx {tx_id}]."
            ),
            Self::Es => format!(
                "{action_label} ({m}) completado: {reclaimed} recuperados en {count} elemento(s), {errors} error(es) [tx {tx_id}]."
            ),
        }];
        if skipped_perm_only > 0 {
            parts.push(match self {
                Self::En => format!("Skipped {skipped_perm_only} permanent-only item(s) in Trash mode."),
                Self::ZhCn => format!("废纸篓模式下已跳过 {skipped_perm_only} 个仅限永删项。"),
                Self::Ja => format!("ゴミ箱モードで完全削除専用 {skipped_perm_only} 件をスキップしました。"),
                Self::Ko => format!("휴지통 모드에서 영구 전용 {skipped_perm_only}개를 건너뛰었습니다."),
                Self::Es => format!("Omitidos {skipped_perm_only} elemento(s) de eliminación permanente."),
            });
        }
        if skipped_blocked > 0 {
            parts.push(match self {
                Self::En => format!("{skipped_blocked} item(s) blocked by SafetyGate."),
                Self::ZhCn => format!("{skipped_blocked} 项被 SafetyGate 拦截。"),
                Self::Ja => format!("{skipped_blocked} 件が SafetyGate でブロックされました。"),
                Self::Ko => format!("{skipped_blocked}개 항목이 SafetyGate에 의해 차단됨."),
                Self::Es => format!("{skipped_blocked} elemento(s) bloqueado(s) por SafetyGate."),
            });
        }
        parts.join(" ")
    }

    pub fn fmt_tx_row_meta(self, ts: &str, mode_raw: &str, ok: u64, fail: u64) -> String {
        let mode = match mode_raw {
            "trash" => self.mode_display(ExecutionMode::Trash),
            "permanent" => self.mode_display(ExecutionMode::Permanent),
            "dry_run" | "dry-run" => self.mode_display(ExecutionMode::DryRun),
            other => other,
        };
        match self {
            Self::En => format!("{ts}  •  {mode}  •  {ok} ok / {fail} fail"),
            Self::ZhCn => format!("{ts}  •  {mode}  •  成功 {ok} / 失败 {fail}"),
            Self::Ja => format!("{ts}  •  {mode}  •  成功 {ok} / 失敗 {fail}"),
            Self::Ko => format!("{ts}  •  {mode}  •  성공 {ok} / 실패 {fail}"),
            Self::Es => format!("{ts}  •  {mode}  •  {ok} ok / {fail} fallo"),
        }
    }

    pub fn fmt_menu_check(label: &str, checked: bool) -> String {
        if checked {
            format!("✓ {label}")
        } else {
            label.to_string()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKey {
    Downloads,
    Caches,
    Developer,
    Home,
}

#[cfg(target_os = "macos")]
fn detect_macos_apple_languages() -> Option<Locale> {
    let out = std::process::Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleLanguages"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // Output looks like: (\n    "zh-Hans-CN",\n    "en-US"\n)
    for line in text.lines() {
        let trimmed = line
            .trim()
            .trim_start_matches('(')
            .trim_end_matches([',', ')'])
            .trim()
            .trim_matches('"');
        if let Some(loc) = Locale::from_code(trimmed) {
            return Some(loc);
        }
    }
    None
}

/// Complete compile-time-checked UI string table.
pub struct Strings {
    // App & brand
    pub app_name: &'static str,
    pub apfs_safe_tag: &'static str,
    pub shortcuts_hint: &'static str,
    pub footer_safe_mode: &'static str,
    pub status_ready: &'static str,
    pub status_cancelled: &'static str,
    pub status_scan_cancelled: &'static str,
    pub status_nothing_to_copy: &'static str,
    pub status_clipboard_pasted: &'static str,
    pub status_selected_all_safe: &'static str,
    pub status_selected_all_orphans: &'static str,

    // macOS Menu Bar
    pub menu_file: &'static str,
    pub menu_edit: &'static str,
    pub menu_view: &'static str,
    pub menu_window: &'static str,
    pub menu_help: &'static str,
    pub menu_about: &'static str,
    pub menu_language: &'static str,
    pub menu_services: &'static str,
    pub menu_hide: &'static str,
    pub menu_hide_others: &'static str,
    pub menu_show_all: &'static str,
    pub menu_quit: &'static str,
    pub menu_run_smart_care: &'static str,
    pub menu_refresh: &'static str,
    pub menu_cancel_scan: &'static str,
    pub menu_mode_trash: &'static str,
    pub menu_mode_permanent: &'static str,
    pub menu_show_main_window: &'static str,
    pub menu_close_window: &'static str,
    pub menu_cut: &'static str,
    pub menu_copy: &'static str,
    pub menu_paste: &'static str,
    pub menu_select_all: &'static str,
    pub menu_minimize: &'static str,
    pub menu_zoom: &'static str,
    pub menu_toggle_fullscreen: &'static str,
    pub menu_github: &'static str,
    pub menu_report_issue: &'static str,
    pub menu_run_doctor: &'static str,

    // About modal
    pub about_tagline: &'static str,
    pub about_safety_note: &'static str,
    pub about_languages_note: &'static str,
    pub about_open_github: &'static str,
    pub common_close: &'static str,

    // Sidebar navigation
    pub nav_smart_care: &'static str,
    pub nav_cleanup: &'static str,
    pub nav_performance: &'static str,
    pub nav_applications: &'static str,
    pub nav_my_clutter: &'static str,
    pub nav_space_lens: &'static str,
    pub nav_restore_safety: &'static str,

    pub desc_smart_care: &'static str,
    pub desc_cleanup: &'static str,
    pub desc_performance: &'static str,
    pub desc_applications: &'static str,
    pub desc_my_clutter: &'static str,
    pub desc_space_lens: &'static str,
    pub desc_restore_safety: &'static str,

    // Sidebar storage card
    pub storage_title: &'static str,
    pub storage_probing: &'static str,
    pub sip_on: &'static str,
    pub sip_off: &'static str,
    pub sip_unknown: &'static str,
    pub fda_on: &'static str,
    pub fda_ltd: &'static str,
    pub fda_unknown: &'static str,

    // Common buttons & labels
    pub common_all: &'static str,
    pub common_scan: &'static str,
    pub common_scan_again: &'static str,
    pub common_scanning: &'static str,
    pub common_refresh: &'static str,
    pub common_refreshing: &'static str,
    pub common_clear: &'static str,
    pub common_cancel: &'static str,
    pub common_dismiss: &'static str,
    pub common_reveal: &'static str,
    pub common_reveal_finder: &'static str,
    pub common_trash: &'static str,
    pub common_delete: &'static str,
    pub common_enable: &'static str,
    pub common_disable: &'static str,
    pub common_review: &'static str,
    pub common_details: &'static str,
    pub common_run_ellipsis: &'static str,
    pub common_unknown: &'static str,
    pub common_just_now: &'static str,
    pub common_none: &'static str,

    // Roots
    pub root_downloads: &'static str,
    pub root_caches: &'static str,
    pub root_developer: &'static str,
    pub root_home: &'static str,

    // Safety tiers & modes
    pub tier_safe: &'static str,
    pub tier_mod: &'static str,
    pub tier_risky: &'static str,
    pub tier_info: &'static str,
    pub tier_block: &'static str,
    pub mode_dry_run: &'static str,
    pub mode_trash: &'static str,
    pub mode_permanent: &'static str,
    pub badge_dry_run: &'static str,
    pub badge_trash: &'static str,
    pub badge_permanent: &'static str,
    pub badge_restore: &'static str,
    pub badge_maintenance: &'static str,
    pub badge_launch_agent: &'static str,
    pub badge_quit_proc: &'static str,
    pub badge_force_quit: &'static str,

    // Confirmation modal
    pub confirm_items: &'static str,
    pub confirm_size_apfs: &'static str,
    pub confirm_perm_warning: &'static str,
    pub confirm_snapshot_warning: &'static str,
    pub confirm_cancel_esc: &'static str,
    pub confirm_restore_btn: &'static str,
    pub confirm_run_cmd_btn: &'static str,
    pub confirm_delete_perm_btn: &'static str,
    pub confirm_move_trash_btn: &'static str,

    // Busy labels
    pub busy_smart_care: &'static str,
    pub busy_smart_scan: &'static str,
    pub busy_loading_apps: &'static str,
    pub busy_exec_smart: &'static str,
    pub busy_uninstall: &'static str,
    pub busy_reset: &'static str,
    pub busy_orphans: &'static str,
    pub busy_space_remove: &'static str,
    pub busy_large_remove: &'static str,
    pub busy_dupes_remove: &'static str,
    pub busy_maintenance: &'static str,

    // Smart Care view
    pub sc_orb_ready: &'static str,
    pub sc_orb_scan: &'static str,
    pub sc_orb_scanning: &'static str,
    pub sc_orb_safe_junk: &'static str,
    pub sc_orb_apfs_safe: &'static str,
    pub sc_hero_scanning: &'static str,
    pub sc_hero_ready_junk: &'static str,
    pub sc_hero_ready_clean: &'static str,
    pub sc_hero_idle: &'static str,
    pub sc_hero_idle_sub: &'static str,
    pub sc_pill_smart_care: &'static str,
    pub sc_pill_verified: &'static str,
    pub sc_tile_cleanup_idle: &'static str,
    pub sc_tile_apps_idle: &'static str,
    pub sc_tile_clutter_cta_idle: &'static str,
    pub sc_tile_clutter_idle: &'static str,
    pub sc_tile_health_title: &'static str,
    pub sc_fda_granted: &'static str,
    pub sc_fda_limited: &'static str,
    pub sc_probing_volume: &'static str,
    pub sc_action_idle: &'static str,
    pub sc_open_space_lens: &'static str,

    // Cleanup view
    pub cat_system_user: &'static str,
    pub cat_developer: &'static str,
    pub cat_browsers: &'static str,
    pub cat_trash: &'static str,
    pub cleanup_strict_free: &'static str,
    pub cleanup_finder_avail: &'static str,
    pub cleanup_max_tier: &'static str,
    pub cleanup_all_categories: &'static str,
    pub cleanup_tier_safe: &'static str,
    pub cleanup_tier_mod: &'static str,
    pub cleanup_tier_risky: &'static str,
    pub cleanup_empty_filtered_t: &'static str,
    pub cleanup_empty_filtered_s: &'static str,
    pub cleanup_empty_scanning_t: &'static str,
    pub cleanup_empty_scanning_s: &'static str,
    pub cleanup_empty_idle_t: &'static str,
    pub cleanup_empty_idle_s: &'static str,
    pub cleanup_run_scan: &'static str,
    pub cleanup_manual_heading: &'static str,
    pub cleanup_perm_only_badge: &'static str,
    pub cleanup_mode_trash_btn: &'static str,
    pub cleanup_mode_perm_btn: &'static str,
    pub cleanup_select_all_safe: &'static str,
    pub cleanup_inspector_title: &'static str,
    pub cleanup_inspector_hint: &'static str,
    pub cleanup_kv_rule_id: &'static str,
    pub cleanup_kv_apfs_alloc: &'static str,
    pub cleanup_kv_logical: &'static str,
    pub cleanup_kv_files: &'static str,
    pub cleanup_kv_age: &'static str,
    pub cleanup_kv_note: &'static str,
    pub cleanup_kv_skipped_run: &'static str,
    pub cleanup_kv_skipped_perm: &'static str,
    pub cleanup_kv_elapsed: &'static str,
    pub cleanup_perm_only_note: &'static str,
    pub cleanup_fda_note: &'static str,
    pub cleanup_running_warn: &'static str,

    // Performance view
    pub perf_filter_user: &'static str,
    pub perf_filter_system: &'static str,
    pub perf_agents_title: &'static str,
    pub perf_empty_none_t: &'static str,
    pub perf_empty_none_s: &'static str,
    pub perf_empty_flt_t: &'static str,
    pub perf_empty_flt_s: &'static str,
    pub perf_badge_user: &'static str,
    pub perf_badge_global: &'static str,
    pub perf_badge_apple: &'static str,
    pub perf_badge_enabled: &'static str,
    pub perf_badge_disabled: &'static str,
    pub perf_badge_run_at_load: &'static str,
    pub perf_maint_title: &'static str,
    pub perf_maint_sub: &'static str,
    pub perf_task_thin_title: &'static str,
    pub perf_task_thin_desc: &'static str,
    pub perf_task_dns_title: &'static str,
    pub perf_task_dns_desc: &'static str,
    pub perf_task_ql_title: &'static str,
    pub perf_task_ql_desc: &'static str,
    pub perf_why_title: &'static str,
    pub perf_why_body: &'static str,
    pub mon_tab_activity: &'static str,
    pub mon_tab_agents: &'static str,
    pub mon_live_on: &'static str,
    pub mon_live_off: &'static str,
    pub mon_procs_title: &'static str,
    pub mon_logs_title: &'static str,
    pub mon_flt_all: &'static str,
    pub mon_flt_crit: &'static str,
    pub mon_flt_res: &'static str,
    pub mon_flt_hang: &'static str,
    pub mon_flt_crash: &'static str,
    pub mon_flt_burst: &'static str,
    pub mon_sev_crit: &'static str,
    pub mon_sev_warn: &'static str,
    pub mon_sev_info: &'static str,
    pub mon_anom_cpu: &'static str,
    pub mon_anom_mem: &'static str,
    pub mon_anom_zombie: &'static str,
    pub mon_anom_hang: &'static str,
    pub mon_anom_err_storm: &'static str,
    pub mon_log_crash: &'static str,
    pub mon_log_hang: &'static str,
    pub mon_log_cpu: &'static str,
    pub mon_log_disk: &'static str,
    pub mon_log_wakeups: &'static str,
    pub mon_log_jetsam: &'static str,
    pub mon_log_burst: &'static str,
    pub mon_badge_protected: &'static str,
    pub mon_btn_quit: &'static str,
    pub mon_btn_force_quit: &'static str,
    pub mon_btn_reveal_log: &'static str,
    pub mon_btn_open_cleanup: &'static str,
    pub mon_btn_open_apps: &'static str,
    pub mon_btn_open_agents: &'static str,
    pub mon_solution_lbl: &'static str,
    pub mon_empty_procs_t: &'static str,
    pub mon_empty_procs_s: &'static str,
    pub mon_empty_logs_t: &'static str,
    pub mon_empty_logs_s: &'static str,
    pub mon_empty_loading_t: &'static str,
    pub mon_empty_loading_s: &'static str,

    // Applications view
    pub apps_tab_installed: &'static str,
    pub apps_tab_orphans: &'static str,
    pub apps_badge_sys: &'static str,
    pub apps_badge_run: &'static str,
    pub apps_badge_app: &'static str,
    pub apps_filter_user: &'static str,
    pub apps_filter_running: &'static str,
    pub apps_filter_system: &'static str,
    pub apps_refresh_both: &'static str,
    pub apps_search_placeholder: &'static str,
    pub apps_search_placeholder_active: &'static str,
    pub apps_empty_loading_t: &'static str,
    pub apps_empty_loading_s: &'static str,
    pub apps_empty_idle_t: &'static str,
    pub apps_empty_idle_s: &'static str,
    pub apps_index_btn: &'static str,
    pub apps_empty_nomatch_t: &'static str,
    pub apps_select_prompt_t: &'static str,
    pub apps_select_prompt_s: &'static str,
    pub apps_bundle_lbl: &'static str,
    pub apps_team_lbl: &'static str,
    pub apps_sys_warning: &'static str,
    pub apps_running_warning: &'static str,
    pub apps_loading_fp: &'static str,
    pub apps_reset_btn: &'static str,
    pub apps_uninstall_btn: &'static str,
    pub apps_orphans_empty_t: &'static str,
    pub apps_orphans_empty_s: &'static str,
    pub apps_select_all_del: &'static str,
    pub apps_clean_orphans: &'static str,

    // My Clutter view
    pub clutter_tab_large: &'static str,
    pub clutter_tab_dupes: &'static str,
    pub clutter_sort_largest: &'static str,
    pub clutter_sort_oldest: &'static str,
    pub clutter_scan_large: &'static str,
    pub clutter_min_size: &'static str,
    pub clutter_age: &'static str,
    pub clutter_any_age: &'static str,
    pub clutter_sort: &'static str,
    pub clutter_large_loading_t: &'static str,
    pub clutter_large_loading_s: &'static str,
    pub clutter_large_idle_t: &'static str,
    pub clutter_large_idle_s: &'static str,
    pub clutter_delete_perm: &'static str,
    pub clutter_move_trash: &'static str,
    pub clutter_scan_dupes: &'static str,
    pub clutter_dupes_empty_t: &'static str,
    pub clutter_dupes_empty_s: &'static str,
    pub clutter_dupes_loading_t: &'static str,
    pub clutter_dupes_loading_s: &'static str,
    pub clutter_dupes_idle_t: &'static str,
    pub clutter_dupes_idle_s: &'static str,
    pub clutter_apfs_clone: &'static str,
    pub clutter_keep: &'static str,
    pub clutter_clone_tag: &'static str,
    pub clutter_last_copy_msg: &'static str,
    pub clutter_keep_newest: &'static str,

    // Space Lens view
    pub space_mode_split: &'static str,
    pub space_mode_bubbles: &'static str,
    pub space_mode_list: &'static str,
    pub space_analyze: &'static str,
    pub space_analyzing: &'static str,
    pub space_up: &'static str,
    pub space_no_subdirs_t: &'static str,
    pub space_no_subdirs_s: &'static str,
    pub space_loading_t: &'static str,
    pub space_loading_s: &'static str,
    pub space_idle_t: &'static str,
    pub space_idle_s: &'static str,
    pub space_analyze_selected: &'static str,
    pub space_bubble_hint: &'static str,

    // Restore & Safety view
    pub rs_audit_title: &'static str,
    pub rs_audit_sub: &'static str,
    pub rs_restore_btn: &'static str,
    pub rs_empty_tx: &'static str,
    pub rs_doctor_title: &'static str,
    pub rs_rerun_doctor: &'static str,
    pub rs_capacity_title: &'static str,
    pub rs_legend_used: &'static str,
    pub rs_legend_purgeable: &'static str,
    pub rs_legend_free: &'static str,
    pub rs_kv_macos: &'static str,
    pub rs_kv_arch: &'static str,
    pub rs_kv_pcores: &'static str,
    pub rs_kv_strict_free: &'static str,
    pub rs_kv_finder_avail: &'static str,
    pub rs_kv_snapshots: &'static str,
    pub rs_caps_title: &'static str,
    pub rs_doctor_running: &'static str,
}

const EN: Strings = Strings {
    app_name: "Open Clean Up",
    apfs_safe_tag: "APFS Safe",
    shortcuts_hint: "⌘R refresh  •  Esc cancel",
    footer_safe_mode: "Safe APFS Mode • I1–I12 Active",
    status_ready: "Ready. Run Smart Care or pick a module (all deletions default to Trash).",
    status_cancelled: "Action cancelled.",
    status_scan_cancelled: "Active scan cancelled.",
    status_nothing_to_copy: "Nothing selected to copy.",
    status_clipboard_pasted: "Pasted text into Applications search.",
    status_selected_all_safe: "Selected all Safe candidates.",
    status_selected_all_orphans: "Selected all gate-deletable orphaned leftovers.",

    menu_file: "File",
    menu_edit: "Edit",
    menu_view: "View",
    menu_window: "Window",
    menu_help: "Help",
    menu_about: "About Open Clean Up",
    menu_language: "Language",
    menu_services: "Services",
    menu_hide: "Hide Open Clean Up",
    menu_hide_others: "Hide Others",
    menu_show_all: "Show All",
    menu_quit: "Quit Open Clean Up",
    menu_run_smart_care: "Run Smart Care Scan",
    menu_refresh: "Refresh Current View",
    menu_cancel_scan: "Cancel Active Scan",
    menu_mode_trash: "Delete Mode: Move to Trash",
    menu_mode_permanent: "Delete Mode: Permanent Delete",
    menu_show_main_window: "Show Main Window",
    menu_close_window: "Close Window",
    menu_cut: "Cut",
    menu_copy: "Copy",
    menu_paste: "Paste",
    menu_select_all: "Select All",
    menu_minimize: "Minimize",
    menu_zoom: "Zoom",
    menu_toggle_fullscreen: "Toggle Full Screen",
    menu_github: "Open Clean Up on GitHub",
    menu_report_issue: "Report an Issue",
    menu_run_doctor: "Run System Diagnostics (Doctor)",

    about_tagline: "Safety-first macOS disk cleaner in pure Rust",
    about_safety_note: "All deletions default to Move to Trash with RENAME_EXCL audit restore and Darwin safety invariants I1–I12.",
    about_languages_note: "Languages: English • 简体中文 • 日本語 • 한국어 • Español",
    about_open_github: "Open GitHub",
    common_close: "Close",

    nav_smart_care: "Smart Care",
    nav_cleanup: "Cleanup",
    nav_performance: "Performance",
    nav_applications: "Applications",
    nav_my_clutter: "My Clutter",
    nav_space_lens: "Space Lens",
    nav_restore_safety: "Restore & Safety",

    desc_smart_care: "Unified health scan across system junk, optimization, apps, clutter, and safety",
    desc_cleanup: "Scan regenerable caches, logs, developer artifacts, and browser caches",
    desc_performance: "Monitor abnormal processes & error logs, LaunchAgents, and safe maintenance",
    desc_applications: "Inspect complete app footprints, uninstall cleanly, and remove orphaned leftovers",
    desc_my_clutter: "Find large & old files and 4-stage BLAKE3 duplicates with APFS clone protection",
    desc_space_lens: "Explore APFS storage visually with interactive bubbles and directory drill-down",
    desc_restore_safety: "Undo Trash transactions safely via RENAME_EXCL and inspect macOS host health",

    storage_title: "Macintosh HD",
    storage_probing: "Probing…",
    sip_on: "SIP On",
    sip_off: "SIP Off",
    sip_unknown: "SIP …",
    fda_on: "FDA On",
    fda_ltd: "FDA Ltd",
    fda_unknown: "FDA …",

    common_all: "All",
    common_scan: "Scan",
    common_scan_again: "Scan Again",
    common_scanning: "Scanning…",
    common_refresh: "Refresh",
    common_refreshing: "Refreshing…",
    common_clear: "Clear",
    common_cancel: "Cancel",
    common_dismiss: "Dismiss",
    common_reveal: "Reveal",
    common_reveal_finder: "Reveal in Finder",
    common_trash: "Trash",
    common_delete: "Delete",
    common_enable: "Enable",
    common_disable: "Disable",
    common_review: "Review",
    common_details: "Details →",
    common_run_ellipsis: "Run…",
    common_unknown: "unknown",
    common_just_now: "just now",
    common_none: "none",

    root_downloads: "Downloads",
    root_caches: "Caches",
    root_developer: "Developer",
    root_home: "Home",

    tier_safe: "SAFE",
    tier_mod: "MOD",
    tier_risky: "RISKY",
    tier_info: "INFO",
    tier_block: "BLOCK",
    mode_dry_run: "Dry Run",
    mode_trash: "Move to Trash",
    mode_permanent: "Permanent Delete",
    badge_dry_run: "DRY RUN (NO CHANGES)",
    badge_trash: "MOVE TO TRASH",
    badge_permanent: "PERMANENT DELETE",
    badge_restore: "RESTORE (RENAME_EXCL)",
    badge_maintenance: "SYSTEM MAINTENANCE",
    badge_launch_agent: "LAUNCH AGENT",
    badge_quit_proc: "QUIT PROCESS",
    badge_force_quit: "FORCE QUIT",

    confirm_items: "Items",
    confirm_size_apfs: "Size (APFS)",
    confirm_perm_warning: "Permanent Delete bypasses Trash and cannot be undone.",
    confirm_snapshot_warning: "Local APFS snapshots exist; space may remain Purgeable until thinned.",
    confirm_cancel_esc: "Cancel (Esc)",
    confirm_restore_btn: "Restore Transaction",
    confirm_run_cmd_btn: "Run Command",
    confirm_delete_perm_btn: "Delete Permanently",
    confirm_move_trash_btn: "Move to Trash",

    busy_smart_care: "Running Smart Care scan…",
    busy_smart_scan: "Scanning caches & dev artifacts…",
    busy_loading_apps: "Indexing installed apps & orphans…",
    busy_exec_smart: "Executing Smart Cleanup…",
    busy_uninstall: "Uninstalling application…",
    busy_reset: "Resetting application…",
    busy_orphans: "Removing orphaned leftovers…",
    busy_space_remove: "Removing Space Lens directory…",
    busy_large_remove: "Removing selected large files…",
    busy_dupes_remove: "Removing duplicate copies…",
    busy_maintenance: "Running maintenance command…",

    sc_orb_ready: "READY",
    sc_orb_scan: "SCAN",
    sc_orb_scanning: "Scanning",
    sc_orb_safe_junk: "Safe Junk",
    sc_orb_apfs_safe: "APFS Safe",
    sc_hero_scanning: "Scanning your Mac safely…",
    sc_hero_ready_junk: "Your Mac is ready for a safe cleanup",
    sc_hero_ready_clean: "Your Mac looks clean and healthy",
    sc_hero_idle: "Keep your Mac fast, clean, and verifiable",
    sc_hero_idle_sub: "Run a unified read-only scan across Cleanup, Applications, Performance, and System Health. Nothing is ever deleted automatically.",
    sc_pill_smart_care: "SMART CARE",
    sc_pill_verified: "I1–I12 VERIFIED",
    sc_tile_cleanup_idle: "Caches, dev artifacts & browser junk",
    sc_tile_apps_idle: "Full footprints & orphaned leftovers",
    sc_tile_clutter_cta_idle: "Scan Clutter",
    sc_tile_clutter_idle: "Large & old files + BLAKE3 duplicate finder",
    sc_tile_health_title: "System Health",
    sc_fda_granted: "FDA GRANTED",
    sc_fda_limited: "FDA LIMITED",
    sc_probing_volume: "Probing APFS volume stats…",
    sc_action_idle: "All cleanup actions default to Move to Trash with RENAME_EXCL audit undo.",
    sc_open_space_lens: "Open Space Lens",

    cat_system_user: "System & User",
    cat_developer: "Developer",
    cat_browsers: "Browsers",
    cat_trash: "Trash",
    cleanup_strict_free: "Strict Free",
    cleanup_finder_avail: "Finder Available",
    cleanup_max_tier: "Max Tier:",
    cleanup_all_categories: "All Categories",
    cleanup_tier_safe: "Safe",
    cleanup_tier_mod: "Moderate",
    cleanup_tier_risky: "Risky",
    cleanup_empty_filtered_t: "No items match these filters",
    cleanup_empty_filtered_s: "Try expanding Max Tier to Moderate/Risky or selecting All Categories.",
    cleanup_empty_scanning_t: "Scanning macOS caches and developer artifacts…",
    cleanup_empty_scanning_s: "Using parallel getattrlistbulk(2) with dataless iCloud protection active.",
    cleanup_empty_idle_t: "No Cleanup results yet",
    cleanup_empty_idle_s: "Click Scan to inspect regenerable caches, logs, dev caches, and browser caches.",
    cleanup_run_scan: "Run Cleanup Scan",
    cleanup_manual_heading: "Manual / Informational Items (never auto-deleted)",
    cleanup_perm_only_badge: "PERM ONLY",
    cleanup_mode_trash_btn: "Move to Trash",
    cleanup_mode_perm_btn: "Permanent",
    cleanup_select_all_safe: "Select All Safe",
    cleanup_inspector_title: "Inspector",
    cleanup_inspector_hint: "Click any candidate row to inspect its canonical path, APFS allocated bytes, and safety metadata.",
    cleanup_kv_rule_id: "Rule ID",
    cleanup_kv_apfs_alloc: "APFS Allocated",
    cleanup_kv_logical: "Logical Size",
    cleanup_kv_files: "Files",
    cleanup_kv_age: "Age",
    cleanup_kv_note: "Note",
    cleanup_kv_skipped_run: "Skipped Running",
    cleanup_kv_skipped_perm: "Skipped Permissions",
    cleanup_kv_elapsed: "Scan Elapsed",
    cleanup_perm_only_note: "Requires Permanent Delete — skipped automatically in Trash mode.",
    cleanup_fda_note: "May require Full Disk Access for complete visibility.",
    cleanup_running_warn: "Running app detected",

    perf_filter_user: "User",
    perf_filter_system: "System",
    perf_agents_title: "Login & Background Items",
    perf_empty_none_t: "No LaunchAgents loaded",
    perf_empty_none_s: "Click Refresh to inspect ~/Library/LaunchAgents and /Library/LaunchAgents.",
    perf_empty_flt_t: "No matching LaunchAgents",
    perf_empty_flt_s: "Switch the filter chip above to view all user or system agents.",
    perf_badge_user: "USER",
    perf_badge_global: "GLOBAL",
    perf_badge_apple: "APPLE",
    perf_badge_enabled: "ENABLED",
    perf_badge_disabled: "DISABLED",
    perf_badge_run_at_load: "RUN AT LOAD",
    perf_maint_title: "Maintenance Tasks",
    perf_maint_sub: "Opt-in, previewed commands executed only after confirmation.",
    perf_task_thin_title: "Thin Local Snapshots",
    perf_task_thin_desc: "Ask Time Machine to purge reclaimable local APFS snapshots (may require admin).",
    perf_task_dns_title: "Flush DNS Cache",
    perf_task_dns_desc: "Clear macOS DNS resolver cache and notify mDNSResponder.",
    perf_task_ql_title: "Reset QuickLook Cache",
    perf_task_ql_desc: "Rebuild Finder QuickLook thumbnail and preview caches.",
    perf_why_title: "Why no RAM purge or periodic scripts?",
    perf_why_body: "macOS manages unified memory automatically, and Apple removed legacy `periodic` scripts in macOS Sequoia. This tool only exposes real, effective commands.",
    mon_tab_activity: "Activity & Logs",
    mon_tab_agents: "LaunchAgents & Maint.",
    mon_live_on: "Live 15s",
    mon_live_off: "Paused",
    mon_procs_title: "Abnormal Processes",
    mon_logs_title: "Error Logs & Crashes",
    mon_flt_all: "All",
    mon_flt_crit: "Critical",
    mon_flt_res: "CPU / RAM",
    mon_flt_hang: "Hangs / Errors",
    mon_flt_crash: "Crashes",
    mon_flt_burst: "Log Bursts",
    mon_sev_crit: "CRITICAL",
    mon_sev_warn: "WARNING",
    mon_sev_info: "INFO",
    mon_anom_cpu: "HIGH CPU",
    mon_anom_mem: "HIGH RAM",
    mon_anom_zombie: "ZOMBIE",
    mon_anom_hang: "HUNG I/O",
    mon_anom_err_storm: "ERRORS",
    mon_log_crash: "CRASH",
    mon_log_hang: "HANG",
    mon_log_cpu: "CPU LIMIT",
    mon_log_disk: "DISK I/O",
    mon_log_wakeups: "WAKEUPS",
    mon_log_jetsam: "JETSAM",
    mon_log_burst: "LOG BURST",
    mon_badge_protected: "PROTECTED",
    mon_btn_quit: "Quit",
    mon_btn_force_quit: "Force",
    mon_btn_reveal_log: "Reveal Log",
    mon_btn_open_cleanup: "Cleanup",
    mon_btn_open_apps: "Apps",
    mon_btn_open_agents: "Agents",
    mon_solution_lbl: "Solution:",
    mon_empty_procs_t: "All running processes look healthy",
    mon_empty_procs_s: "No runaway CPU, excessive RAM, zombie, or hung processes found.",
    mon_empty_logs_t: "No recent crashes or error bursts",
    mon_empty_logs_s: "DiagnosticReports and Unified Log look quiet in the selected window.",
    mon_empty_loading_t: "Scanning processes & logs...",
    mon_empty_loading_s: "Checking CPU/RAM anomalies, DiagnosticReports, and Unified Log.",

    apps_tab_installed: "Installed Apps",
    apps_tab_orphans: "Orphans",
    apps_filter_user: "User Apps",
    apps_filter_running: "Running",
    apps_filter_system: "System",
    apps_refresh_both: "Refresh Apps & Orphans",
    apps_search_placeholder: "Click to filter apps by name or bundle ID…",
    apps_search_placeholder_active: "Type to filter apps by name or bundle ID…|",
    apps_empty_loading_t: "Indexing installed applications…",
    apps_empty_loading_s: "Inspecting Info.plist and Mach-O Team IDs without crawling bundle sizes.",
    apps_empty_idle_t: "No applications loaded yet",
    apps_empty_idle_s: "Click Refresh Apps & Orphans to index /Applications and ~/Applications.",
    apps_index_btn: "Index Apps",
    apps_empty_nomatch_t: "No matching applications",
    apps_select_prompt_t: "Select an application",
    apps_select_prompt_s: "Click an app to lazily inspect its macOS caches, preferences, containers, and Team-ID shared data.",
    apps_bundle_lbl: "Bundle",
    apps_team_lbl: "Team",
    apps_sys_warning: "System or SIP-restricted app — Uninstall & Reset are disabled.",
    apps_running_warning: "Application is currently running — quit it before uninstalling or resetting.",
    apps_loading_fp: "Computing full Library footprint & Team-ID Group Container ref-counts…",
    apps_reset_btn: "Reset App",
    apps_uninstall_btn: "Uninstall App",
    apps_orphans_empty_t: "No orphaned leftovers found",
    apps_orphans_empty_s: "Refresh Apps & Orphans to scan ~/Library for reverse-DNS leftovers from uninstalled apps.",
    apps_select_all_del: "Select All Deletable",
    apps_clean_orphans: "Clean Selected Orphans",
    apps_badge_sys: "SYS",
    apps_badge_run: "RUN",
    apps_badge_app: "APP",

    clutter_tab_large: "Large & Old Files",
    clutter_tab_dupes: "Duplicates",
    clutter_sort_largest: "Largest First",
    clutter_sort_oldest: "Oldest First",
    clutter_scan_large: "Scan Large Files",
    clutter_min_size: "Min Size:",
    clutter_age: "Age:",
    clutter_any_age: "Any Age",
    clutter_sort: "Sort:",
    clutter_large_loading_t: "Scanning for large & old files…",
    clutter_large_loading_s: "Using bounded O(K × threads) min-heaps with zero dataless downloads.",
    clutter_large_idle_t: "No large file results yet",
    clutter_large_idle_s: "Choose a root, minimum size, and optional age filter, then click Scan Large Files.",
    clutter_delete_perm: "Delete Selected Permanently",
    clutter_move_trash: "Move Selected to Trash",
    clutter_scan_dupes: "Scan Duplicates",
    clutter_dupes_empty_t: "No duplicate files found",
    clutter_dupes_empty_s: "All examined files have unique content hashes (hardlinks and dataless cloud files are excluded).",
    clutter_dupes_loading_t: "Running 4-stage BLAKE3 duplicate scan…",
    clutter_dupes_loading_s: "Size bucket → 4 KiB head/tail F_NOCACHE → 128 KiB full hash → APFS clone check.",
    clutter_dupes_idle_t: "No duplicate scan results yet",
    clutter_dupes_idle_s: "Choose a folder and minimum file size, then click Scan Duplicates (always keeps >= 1 copy).",
    clutter_apfs_clone: "APFS CLONE",
    clutter_keep: "KEEP",
    clutter_clone_tag: "(clone)",
    clutter_last_copy_msg: "At least 1 copy must be kept in every duplicate group.",
    clutter_keep_newest: "Select Extras (Keep Newest)",

    space_mode_split: "Split",
    space_mode_bubbles: "Bubbles",
    space_mode_list: "List",
    space_analyze: "Analyze",
    space_analyzing: "Analyzing…",
    space_up: "← Up",
    space_no_subdirs_t: "No subdirectories here",
    space_no_subdirs_s: "Files live directly inside this directory. Click Up to return to the parent folder.",
    space_loading_t: "Analyzing disk usage…",
    space_loading_s: "Building a compact directory arena via parallel getattrlistbulk(2).",
    space_idle_t: "Space Lens ready",
    space_idle_s: "Pick a quick root above and click Analyze to explore APFS storage bubbles.",
    space_analyze_selected: "Analyze Selected Root",
    space_bubble_hint: "Click any bubble to drill down",

    rs_audit_title: "Audit Journal & Safe Restore",
    rs_audit_sub: "Restores trashed items atomically via RENAME_EXCL (never overwrites existing files).",
    rs_restore_btn: "Restore Transaction",
    rs_empty_tx: "No audit transactions recorded yet. Move-to-Trash operations log JSONL records here.",
    rs_doctor_title: "System Health & APFS Storage",
    rs_rerun_doctor: "Re-run Doctor",
    rs_capacity_title: "APFS Disk Capacity",
    rs_legend_used: "Used",
    rs_legend_purgeable: "Purgeable",
    rs_legend_free: "Strict Free",
    rs_kv_macos: "macOS",
    rs_kv_arch: "Architecture",
    rs_kv_pcores: "P-Cores",
    rs_kv_strict_free: "Strict Free Space",
    rs_kv_finder_avail: "Finder Available",
    rs_kv_snapshots: "Local APFS Snapshots",
    rs_caps_title: "Darwin Kernel Safety Capabilities",
    rs_doctor_running: "Running strictly read-only macOS diagnostics…",
};

const ZH_CN: Strings = Strings {
    app_name: "Open Clean Up",
    apfs_safe_tag: "APFS 安全",
    shortcuts_hint: "⌘R 刷新  •  Esc 取消",
    footer_safe_mode: "APFS 安全模式 • I1–I12 已启用",
    status_ready: "已就绪。运行智能关怀或选择功能模块（所有删除默认移至废纸篓）。",
    status_cancelled: "操作已取消。",
    status_scan_cancelled: "当前扫描已取消。",
    status_nothing_to_copy: "没有可复制的内容。",
    status_clipboard_pasted: "已粘贴到应用搜索框。",
    status_selected_all_safe: "已全选安全候选项。",
    status_selected_all_orphans: "已全选可安全删除的残留项。",

    menu_file: "文件",
    menu_edit: "编辑",
    menu_view: "视图",
    menu_window: "窗口",
    menu_help: "帮助",
    menu_about: "关于 Open Clean Up",
    menu_language: "语言 / Language",
    menu_services: "服务",
    menu_hide: "隐藏 Open Clean Up",
    menu_hide_others: "隐藏其他",
    menu_show_all: "全部显示",
    menu_quit: "退出 Open Clean Up",
    menu_run_smart_care: "运行智能关怀扫描",
    menu_refresh: "刷新当前视图",
    menu_cancel_scan: "取消当前扫描",
    menu_mode_trash: "删除模式：移至废纸篓",
    menu_mode_permanent: "删除模式：永久删除",
    menu_show_main_window: "显示主窗口",
    menu_close_window: "关闭窗口",
    menu_cut: "剪切",
    menu_copy: "拷贝",
    menu_paste: "粘贴",
    menu_select_all: "全选",
    menu_minimize: "最小化",
    menu_zoom: "缩放",
    menu_toggle_fullscreen: "切换全屏",
    menu_github: "访问 GitHub 仓库",
    menu_report_issue: "报告问题",
    menu_run_doctor: "运行系统诊断 (Doctor)",

    about_tagline: "基于纯 Rust 的安全优先 macOS 磁盘清理工具",
    about_safety_note: "所有删除默认移至废纸篓，并基于 RENAME_EXCL 审计日志支持安全恢复，全程强制执行 I1–I12 不变量。",
    about_languages_note: "支持语言：English • 简体中文 • 日本語 • 한국어 • Español",
    about_open_github: "打开 GitHub",
    common_close: "关闭",

    nav_smart_care: "智能关怀",
    nav_cleanup: "垃圾清理",
    nav_performance: "性能优化",
    nav_applications: "应用程序",
    nav_my_clutter: "我的杂项",
    nav_space_lens: "空间透镜",
    nav_restore_safety: "恢复与安全",

    desc_smart_care: "一站式只读健康扫描，涵盖垃圾、启动项、应用、杂项与系统安全",
    desc_cleanup: "扫描可重新生成的系统缓存、日志、开发缓存与浏览器缓存",
    desc_performance: "监控异常进程与错误日志、管理 LaunchAgents 并执行安全维护",
    desc_applications: "查看应用完整占用明细、彻底卸载应用并清理残留文件",
    desc_my_clutter: "查找大文件/旧文件及四阶段 BLAKE3 重复文件（保护 APFS 克隆）",
    desc_space_lens: "通过交互式气泡图和目录钻取可视化探索 APFS 空间",
    desc_restore_safety: "通过 RENAME_EXCL 安全撤销废纸篓操作并查看系统诊断",

    storage_title: "Macintosh HD",
    storage_probing: "探测中…",
    sip_on: "SIP 开启",
    sip_off: "SIP 关闭",
    sip_unknown: "SIP …",
    fda_on: "FDA 已开",
    fda_ltd: "FDA 受限",
    fda_unknown: "FDA …",

    common_all: "全部",
    common_scan: "扫描",
    common_scan_again: "重新扫描",
    common_scanning: "扫描中…",
    common_refresh: "刷新",
    common_refreshing: "刷新中…",
    common_clear: "清除",
    common_cancel: "取消",
    common_dismiss: "关闭",
    common_reveal: "定位",
    common_reveal_finder: "在访达中显示",
    common_trash: "废纸篓",
    common_delete: "删除",
    common_enable: "启用",
    common_disable: "禁用",
    common_review: "查看",
    common_details: "详情 →",
    common_run_ellipsis: "运行…",
    common_unknown: "未知",
    common_just_now: "刚刚",
    common_none: "无",

    root_downloads: "下载",
    root_caches: "缓存",
    root_developer: "开发",
    root_home: "主目录",

    tier_safe: "安全",
    tier_mod: "中等",
    tier_risky: "风险",
    tier_info: "提示",
    tier_block: "拦截",
    mode_dry_run: "试运行",
    mode_trash: "移至废纸篓",
    mode_permanent: "永久删除",
    badge_dry_run: "试运行（无改动）",
    badge_trash: "移至废纸篓",
    badge_permanent: "永久删除",
    badge_restore: "恢复 (RENAME_EXCL)",
    badge_maintenance: "系统维护",
    badge_launch_agent: "启动代理",
    badge_quit_proc: "退出进程",
    badge_force_quit: "强制退出",

    confirm_items: "项目数",
    confirm_size_apfs: "大小 (APFS)",
    confirm_perm_warning: "永久删除将绕过废纸篓且无法撤销。",
    confirm_snapshot_warning: "存在 APFS 本地快照；在精简前释放空间可能仍计入“可清除”。",
    confirm_cancel_esc: "取消 (Esc)",
    confirm_restore_btn: "恢复此事务",
    confirm_run_cmd_btn: "执行命令",
    confirm_delete_perm_btn: "永久删除",
    confirm_move_trash_btn: "移至废纸篓",

    busy_smart_care: "正在运行智能关怀扫描…",
    busy_smart_scan: "正在扫描缓存与开发产物…",
    busy_loading_apps: "正在索引应用与残留项…",
    busy_exec_smart: "正在执行智能清理…",
    busy_uninstall: "正在卸载应用…",
    busy_reset: "正在重置应用…",
    busy_orphans: "正在移除残留文件…",
    busy_space_remove: "正在移除空间透镜目录…",
    busy_large_remove: "正在移除所选大文件…",
    busy_dupes_remove: "正在移除重复副本…",
    busy_maintenance: "正在执行维护命令…",

    sc_orb_ready: "就绪",
    sc_orb_scan: "扫描",
    sc_orb_scanning: "扫描中",
    sc_orb_safe_junk: "安全垃圾",
    sc_orb_apfs_safe: "APFS 安全",
    sc_hero_scanning: "正在安全扫描你的 Mac…",
    sc_hero_ready_junk: "你的 Mac 可以进行一次安全清理",
    sc_hero_ready_clean: "你的 Mac 状态清爽且健康",
    sc_hero_idle: "让你的 Mac 快速、整洁且可验证",
    sc_hero_idle_sub: "对垃圾清理、应用、性能与系统健康执行统一只读扫描，绝不自动删除任何文件。",
    sc_pill_smart_care: "智能关怀",
    sc_pill_verified: "I1–I12 已验证",
    sc_tile_cleanup_idle: "系统缓存、开发产物与浏览器缓存",
    sc_tile_apps_idle: "完整占用明细与残留文件",
    sc_tile_clutter_cta_idle: "扫描杂项",
    sc_tile_clutter_idle: "大文件/旧文件与 BLAKE3 查重",
    sc_tile_health_title: "系统健康",
    sc_fda_granted: "FDA 已授权",
    sc_fda_limited: "FDA 受限",
    sc_probing_volume: "正在探测 APFS 宗卷信息…",
    sc_action_idle: "所有清理操作默认移至废纸篓，并支持 RENAME_EXCL 审计撤销。",
    sc_open_space_lens: "打开空间透镜",

    cat_system_user: "系统与用户",
    cat_developer: "开发",
    cat_browsers: "浏览器",
    cat_trash: "废纸篓",
    cleanup_strict_free: "严格可用",
    cleanup_finder_avail: "访达可用",
    cleanup_max_tier: "最高风险级：",
    cleanup_all_categories: "全部分类",
    cleanup_tier_safe: "安全",
    cleanup_tier_mod: "中等",
    cleanup_tier_risky: "风险",
    cleanup_empty_filtered_t: "没有匹配筛选条件的结果",
    cleanup_empty_filtered_s: "请尝试将最高风险级调整为中等/风险，或选择全部分类。",
    cleanup_empty_scanning_t: "正在扫描 macOS 缓存与开发产物…",
    cleanup_empty_scanning_s: "使用并行 getattrlistbulk(2)，已启用 iCloud 云端占位文件保护。",
    cleanup_empty_idle_t: "尚无清理结果",
    cleanup_empty_idle_s: "点击扫描以检查可重新生成的缓存、日志、开发缓存与浏览器缓存。",
    cleanup_run_scan: "运行清理扫描",
    cleanup_manual_heading: "手动 / 提示项目（绝不自动删除）",
    cleanup_perm_only_badge: "仅限永删",
    cleanup_mode_trash_btn: "移至废纸篓",
    cleanup_mode_perm_btn: "永久删除",
    cleanup_select_all_safe: "全选安全项",
    cleanup_inspector_title: "检查器",
    cleanup_inspector_hint: "点击任意候选项查看规范路径、APFS 分配大小及安全元数据。",
    cleanup_kv_rule_id: "规则 ID",
    cleanup_kv_apfs_alloc: "APFS 分配",
    cleanup_kv_logical: "逻辑大小",
    cleanup_kv_files: "文件数",
    cleanup_kv_age: "时间",
    cleanup_kv_note: "备注",
    cleanup_kv_skipped_run: "跳过运行中",
    cleanup_kv_skipped_perm: "跳过权限受限",
    cleanup_kv_elapsed: "扫描耗时",
    cleanup_perm_only_note: "仅支持永久删除 — 废纸篓模式下会自动跳过。",
    cleanup_fda_note: "可能需要完全磁盘访问权限以获取完整结果。",
    cleanup_running_warn: "检测到应用正在运行",

    perf_filter_user: "用户",
    perf_filter_system: "系统",
    perf_agents_title: "登录与后台项目",
    perf_empty_none_t: "尚未加载 LaunchAgents",
    perf_empty_none_s: "点击刷新检查 ~/Library/LaunchAgents 与 /Library/LaunchAgents。",
    perf_empty_flt_t: "无匹配的 LaunchAgents",
    perf_empty_flt_s: "切换上方筛选标签以查看用户或系统代理。",
    perf_badge_user: "用户",
    perf_badge_global: "全局",
    perf_badge_apple: "APPLE",
    perf_badge_enabled: "已启用",
    perf_badge_disabled: "已禁用",
    perf_badge_run_at_load: "开机启动",
    perf_maint_title: "系统维护任务",
    perf_maint_sub: "可选且提前预览命令，仅在确认后执行。",
    perf_task_thin_title: "精简本地快照",
    perf_task_thin_desc: "请求时间机器清理可回收的 APFS 本地快照（可能需要管理员权限）。",
    perf_task_dns_title: "刷新 DNS 缓存",
    perf_task_dns_desc: "清除 macOS DNS 解析缓存并通知 mDNSResponder。",
    perf_task_ql_title: "重置快速查看缓存",
    perf_task_ql_desc: "重建访达快速查看缩略图与预览缓存。",
    perf_why_title: "为何不提供内存清理或 periodic 脚本？",
    perf_why_body: "macOS 会自动管理统一内存，且 Apple 已在 macOS Sequoia 中移除旧版 `periodic` 脚本。本工具仅提供真实有效的命令。",
    mon_tab_activity: "进程与日志监控",
    mon_tab_agents: "启动代理与维护",
    mon_live_on: "实时 15s",
    mon_live_off: "已暂停",
    mon_procs_title: "异常进程",
    mon_logs_title: "错误日志与崩溃报告",
    mon_flt_all: "全部",
    mon_flt_crit: "严重",
    mon_flt_res: "CPU/内存",
    mon_flt_hang: "卡死/报错",
    mon_flt_crash: "崩溃/卡死",
    mon_flt_burst: "日志刷屏",
    mon_sev_crit: "严重",
    mon_sev_warn: "警告",
    mon_sev_info: "提示",
    mon_anom_cpu: "高 CPU",
    mon_anom_mem: "高内存",
    mon_anom_zombie: "僵尸",
    mon_anom_hang: "I/O 卡死",
    mon_anom_err_storm: "报错风暴",
    mon_log_crash: "崩溃",
    mon_log_hang: "卡死",
    mon_log_cpu: "CPU 超限",
    mon_log_disk: "高频写入",
    mon_log_wakeups: "高频唤醒",
    mon_log_jetsam: "内存回收",
    mon_log_burst: "日志刷屏",
    mon_badge_protected: "受保护",
    mon_btn_quit: "退出",
    mon_btn_force_quit: "强退",
    mon_btn_reveal_log: "定位报告",
    mon_btn_open_cleanup: "去清理",
    mon_btn_open_apps: "看应用",
    mon_btn_open_agents: "看代理",
    mon_solution_lbl: "建议方案：",
    mon_empty_procs_t: "所有进程运行正常",
    mon_empty_procs_s: "未检测到高 CPU、高内存、僵尸或卡死进程。",
    mon_empty_logs_t: "暂无近期崩溃或错误日志",
    mon_empty_logs_s: "所选时间窗口内 DiagnosticReports 与统一日志均无异常。",
    mon_empty_loading_t: "正在扫描进程与错误日志...",
    mon_empty_loading_s: "正在分析 CPU/内存、诊断报告和统一错误日志。",

    apps_tab_installed: "已安装应用",
    apps_tab_orphans: "残留文件",
    apps_filter_user: "用户应用",
    apps_filter_running: "运行中",
    apps_filter_system: "系统",
    apps_refresh_both: "刷新应用与残留",
    apps_search_placeholder: "点击按名称或 Bundle ID 筛选…",
    apps_search_placeholder_active: "输入名称或 Bundle ID 筛选…|",
    apps_empty_loading_t: "正在索引已安装应用…",
    apps_empty_loading_s: "仅解析 Info.plist 与 Mach-O Team ID，不遍历应用包体积。",
    apps_empty_idle_t: "尚未加载应用",
    apps_empty_idle_s: "点击刷新以索引 /Applications 与 ~/Applications。",
    apps_index_btn: "索引应用",
    apps_empty_nomatch_t: "无匹配应用",
    apps_select_prompt_t: "选择一个应用",
    apps_select_prompt_s: "点击应用查看其缓存、偏好设置、容器与 Team-ID 共享数据。",
    apps_bundle_lbl: "Bundle",
    apps_team_lbl: "团队",
    apps_sys_warning: "系统或受 SIP 保护的应用 — 已禁用卸载与重置。",
    apps_running_warning: "应用正在运行 — 请先退出后再卸载或重置。",
    apps_loading_fp: "正在计算资源库占用与 Team-ID 组容器引用计数…",
    apps_reset_btn: "重置应用",
    apps_uninstall_btn: "卸载应用",
    apps_orphans_empty_t: "未发现残留文件",
    apps_orphans_empty_s: "刷新以扫描 ~/Library 中已卸载应用的反向域名残留。",
    apps_select_all_del: "全选可删除项",
    apps_clean_orphans: "清理所选残留",
    apps_badge_sys: "系统",
    apps_badge_run: "运行",
    apps_badge_app: "应用",

    clutter_tab_large: "大文件与旧文件",
    clutter_tab_dupes: "重复文件",
    clutter_sort_largest: "按大小",
    clutter_sort_oldest: "按时间",
    clutter_scan_large: "扫描大文件",
    clutter_min_size: "最小大小：",
    clutter_age: "时间：",
    clutter_any_age: "不限",
    clutter_sort: "排序：",
    clutter_large_loading_t: "正在扫描大文件与旧文件…",
    clutter_large_loading_s: "使用有界最小堆并禁止下载 iCloud 云端文件。",
    clutter_large_idle_t: "尚无大文件扫描结果",
    clutter_large_idle_s: "选择目录、最小大小和时间条件，然后点击扫描大文件。",
    clutter_delete_perm: "永久删除所选",
    clutter_move_trash: "移至废纸篓",
    clutter_scan_dupes: "扫描重复文件",
    clutter_dupes_empty_t: "未发现重复文件",
    clutter_dupes_empty_s: "所有已检查文件内容哈希唯一（已排除硬链接与云端占位文件）。",
    clutter_dupes_loading_t: "正在执行四阶段 BLAKE3 查重…",
    clutter_dupes_loading_s: "大小分桶 → 4 KiB 头尾哈希 → 128 KiB 全量哈希 → APFS 克隆检测。",
    clutter_dupes_idle_t: "尚无重复文件结果",
    clutter_dupes_idle_s: "选择目录和最小文件大小后点击扫描（每组至少保留 1 份）。",
    clutter_apfs_clone: "APFS 克隆",
    clutter_keep: "保留",
    clutter_clone_tag: "(克隆)",
    clutter_last_copy_msg: "每组重复文件中至少必须保留 1 份。",
    clutter_keep_newest: "选多余项（保留最新）",

    space_mode_split: "分屏",
    space_mode_bubbles: "气泡",
    space_mode_list: "列表",
    space_analyze: "分析",
    space_analyzing: "分析中…",
    space_up: "← 上级",
    space_no_subdirs_t: "此处没有子目录",
    space_no_subdirs_s: "文件直接位于该目录下。点击上级返回。",
    space_loading_t: "正在分析磁盘占用…",
    space_loading_s: "正在通过并行 getattrlistbulk(2) 构建目录树。",
    space_idle_t: "空间透镜已就绪",
    space_idle_s: "选择上方目录并点击分析，以气泡图探索 APFS 空间。",
    space_analyze_selected: "分析当前目录",
    space_bubble_hint: "点击任意气泡下钻查看",

    rs_audit_title: "审计日志与安全恢复",
    rs_audit_sub: "通过 RENAME_EXCL 原子恢复废纸篓项目（绝不覆盖现有文件）。",
    rs_restore_btn: "恢复事务",
    rs_empty_tx: "尚无审计事务记录。移至废纸篓操作会在此记录 JSONL 日志。",
    rs_doctor_title: "系统健康与 APFS 存储",
    rs_rerun_doctor: "重新诊断",
    rs_capacity_title: "APFS 磁盘容量",
    rs_legend_used: "已用",
    rs_legend_purgeable: "可清除",
    rs_legend_free: "严格可用",
    rs_kv_macos: "macOS",
    rs_kv_arch: "架构",
    rs_kv_pcores: "性能核心",
    rs_kv_strict_free: "严格可用空间",
    rs_kv_finder_avail: "访达可用空间",
    rs_kv_snapshots: "APFS 本地快照",
    rs_caps_title: "Darwin 内核安全能力",
    rs_doctor_running: "正在运行严格只读的 macOS 诊断…",
};

const JA: Strings = Strings {
    app_name: "Open Clean Up",
    apfs_safe_tag: "APFS 安全",
    shortcuts_hint: "⌘R 更新  •  Esc 取消",
    footer_safe_mode: "APFS 安全モード • I1–I12 有効",
    status_ready: "準備完了。スマートケアを実行するかモジュールを選択してください（既定はゴミ箱移動）。",
    status_cancelled: "操作をキャンセルしました。",
    status_scan_cancelled: "スキャンをキャンセルしました。",
    status_nothing_to_copy: "コピー対象が選択されていません。",
    status_clipboard_pasted: "アプリ検索欄にペーストしました。",
    status_selected_all_safe: "すべての安全項目を選択しました。",
    status_selected_all_orphans: "削除可能な残留項目をすべて選択しました。",

    menu_file: "ファイル",
    menu_edit: "編集",
    menu_view: "表示",
    menu_window: "ウインドウ",
    menu_help: "ヘルプ",
    menu_about: "Open Clean Up について",
    menu_language: "言語 / Language",
    menu_services: "サービス",
    menu_hide: "Open Clean Up を隠す",
    menu_hide_others: "ほかを隠す",
    menu_show_all: "すべてを表示",
    menu_quit: "Open Clean Up を終了",
    menu_run_smart_care: "スマートケアを実行",
    menu_refresh: "現在の画面を更新",
    menu_cancel_scan: "スキャンをキャンセル",
    menu_mode_trash: "削除モード: ゴミ箱へ移動",
    menu_mode_permanent: "削除モード: 完全に削除",
    menu_show_main_window: "メインウインドウを表示",
    menu_close_window: "ウインドウを閉じる",
    menu_cut: "カット",
    menu_copy: "コピー",
    menu_paste: "ペースト",
    menu_select_all: "すべてを選択",
    menu_minimize: "しまう",
    menu_zoom: "拡大/縮小",
    menu_toggle_fullscreen: "フルスクリーン切り替え",
    menu_github: "GitHub を開く",
    menu_report_issue: "問題を報告",
    menu_run_doctor: "システム診断 (Doctor) を実行",

    about_tagline: "安全最優先・純 Rust 製 macOS ディスククリーナー",
    about_safety_note: "すべての削除は既定でゴミ箱移動となり、RENAME_EXCL 監査ログによる復元と不変条件 I1–I12 を強制します。",
    about_languages_note: "対応言語: English • 简体中文 • 日本語 • 한국어 • Español",
    about_open_github: "GitHub を開く",
    common_close: "閉じる",

    nav_smart_care: "スマートケア",
    nav_cleanup: "クリーンアップ",
    nav_performance: "パフォーマンス",
    nav_applications: "アプリ",
    nav_my_clutter: "不要ファイル",
    nav_space_lens: "スペースレンズ",
    nav_restore_safety: "復元と安全",

    desc_smart_care: "不要データ・起動項目・アプリ・重複・システム健康を一括で読み取り専用スキャン",
    desc_cleanup: "再生成可能なキャッシュ、ログ、開発キャッシュ、ブラウザキャッシュを検出",
    desc_performance: "異常プロセス・エラーログ監視、ログイン項目管理、安全な保守を実行",
    desc_applications: "アプリの関連ファイルを完全表示し、アンインストールや残留削除を実施",
    desc_my_clutter: "大きな/古いファイルと 4 段階 BLAKE3 重複検出（APFS クローン保護）",
    desc_space_lens: "インタラクティブなバブル図で APFS ストレージ容量を視覚化",
    desc_restore_safety: "RENAME_EXCL でゴミ箱移動を安全に復元し、ホスト診断を確認",

    storage_title: "Macintosh HD",
    storage_probing: "確認中…",
    sip_on: "SIP 有効",
    sip_off: "SIP 無効",
    sip_unknown: "SIP …",
    fda_on: "FDA 有効",
    fda_ltd: "FDA 制限",
    fda_unknown: "FDA …",

    common_all: "すべて",
    common_scan: "スキャン",
    common_scan_again: "再スキャン",
    common_scanning: "スキャン中…",
    common_refresh: "更新",
    common_refreshing: "更新中…",
    common_clear: "クリア",
    common_cancel: "キャンセル",
    common_dismiss: "閉じる",
    common_reveal: "表示",
    common_reveal_finder: "Finder で表示",
    common_trash: "ゴミ箱",
    common_delete: "削除",
    common_enable: "有効化",
    common_disable: "無効化",
    common_review: "確認",
    common_details: "詳細 →",
    common_run_ellipsis: "実行…",
    common_unknown: "不明",
    common_just_now: "たった今",
    common_none: "なし",

    root_downloads: "ダウンロード",
    root_caches: "キャッシュ",
    root_developer: "開発",
    root_home: "ホーム",

    tier_safe: "安全",
    tier_mod: "注意",
    tier_risky: "危険",
    tier_info: "情報",
    tier_block: "保護",
    mode_dry_run: "シミュレーション",
    mode_trash: "ゴミ箱へ移動",
    mode_permanent: "完全削除",
    badge_dry_run: "シミュレーション（変更なし）",
    badge_trash: "ゴミ箱へ移動",
    badge_permanent: "完全削除",
    badge_restore: "復元 (RENAME_EXCL)",
    badge_maintenance: "メンテナンス",
    badge_launch_agent: "起動エージェント",
    badge_quit_proc: "プロセス終了",
    badge_force_quit: "強制終了",

    confirm_items: "項目数",
    confirm_size_apfs: "サイズ (APFS)",
    confirm_perm_warning: "完全削除はゴミ箱を経由せず、元に戻せません。",
    confirm_snapshot_warning: "ローカル APFS スナップショットが存在するため、縮小までパージ可能のまま残る場合があります。",
    confirm_cancel_esc: "キャンセル (Esc)",
    confirm_restore_btn: "トランザクションを復元",
    confirm_run_cmd_btn: "コマンドを実行",
    confirm_delete_perm_btn: "完全に削除",
    confirm_move_trash_btn: "ゴミ箱へ移動",

    busy_smart_care: "スマートケアをスキャン中…",
    busy_smart_scan: "キャッシュ・開発データをスキャン中…",
    busy_loading_apps: "アプリと残留項目を索引化中…",
    busy_exec_smart: "クリーンアップを実行中…",
    busy_uninstall: "アプリをアンインストール中…",
    busy_reset: "アプリをリセット中…",
    busy_orphans: "残留項目を削除中…",
    busy_space_remove: "ディレクトリを削除中…",
    busy_large_remove: "選択した大きなファイルを削除中…",
    busy_dupes_remove: "重複コピーを削除中…",
    busy_maintenance: "メンテナンスコマンドを実行中…",

    sc_orb_ready: "準備完了",
    sc_orb_scan: "開始",
    sc_orb_scanning: "処理中",
    sc_orb_safe_junk: "安全項目",
    sc_orb_apfs_safe: "APFS 安全",
    sc_hero_scanning: "Mac を安全にスキャンしています…",
    sc_hero_ready_junk: "安全なクリーンアップの準備が整いました",
    sc_hero_ready_clean: "Mac はクリーンで健全な状態です",
    sc_hero_idle: "Mac を高速・清潔・検証可能に維持",
    sc_hero_idle_sub: "クリーンアップ、アプリ、パフォーマンス、システム健康を一括で読み取り専用スキャンします。自動削除は行いません。",
    sc_pill_smart_care: "スマートケア",
    sc_pill_verified: "I1–I12 検証済",
    sc_tile_cleanup_idle: "キャッシュ・開発データ・ブラウザゴミ",
    sc_tile_apps_idle: "関連ファイルと残留データ",
    sc_tile_clutter_cta_idle: "スキャン",
    sc_tile_clutter_idle: "大きな/古いファイルと BLAKE3 重複検出",
    sc_tile_health_title: "システム健康",
    sc_fda_granted: "FDA 許可済",
    sc_fda_limited: "FDA 制限中",
    sc_probing_volume: "APFS ボリューム情報を取得中…",
    sc_action_idle: "削除は既定でゴミ箱移動となり、RENAME_EXCL 監査復元に対応します。",
    sc_open_space_lens: "スペースレンズを開く",

    cat_system_user: "システム/ユーザー",
    cat_developer: "開発",
    cat_browsers: "ブラウザ",
    cat_trash: "ゴミ箱",
    cleanup_strict_free: "厳密空き容量",
    cleanup_finder_avail: "Finder 利用可能",
    cleanup_max_tier: "最大リスク:",
    cleanup_all_categories: "全カテゴリ",
    cleanup_tier_safe: "安全",
    cleanup_tier_mod: "中程度",
    cleanup_tier_risky: "危険",
    cleanup_empty_filtered_t: "条件に一致する項目はありません",
    cleanup_empty_filtered_s: "最大リスクを広げるか、全カテゴリを選択してください。",
    cleanup_empty_scanning_t: "macOS キャッシュと開発データをスキャン中…",
    cleanup_empty_scanning_s: "並列 getattrlistbulk(2) と iCloud 未取得保護が有効です。",
    cleanup_empty_idle_t: "スキャン結果がありません",
    cleanup_empty_idle_s: "スキャンを押して再生成可能なキャッシュやログを検査してください。",
    cleanup_run_scan: "クリーンアップを実行",
    cleanup_manual_heading: "手動 / 情報項目（自動削除されません）",
    cleanup_perm_only_badge: "完全削除専用",
    cleanup_mode_trash_btn: "ゴミ箱",
    cleanup_mode_perm_btn: "完全削除",
    cleanup_select_all_safe: "安全項目を全選択",
    cleanup_inspector_title: "インスペクタ",
    cleanup_inspector_hint: "行をクリックするとパス、APFS 割当容量、安全情報を表示します。",
    cleanup_kv_rule_id: "ルール ID",
    cleanup_kv_apfs_alloc: "APFS 割当",
    cleanup_kv_logical: "論理サイズ",
    cleanup_kv_files: "ファイル数",
    cleanup_kv_age: "経過",
    cleanup_kv_note: "メモ",
    cleanup_kv_skipped_run: "実行中スキップ",
    cleanup_kv_skipped_perm: "権限スキップ",
    cleanup_kv_elapsed: "所要時間",
    cleanup_perm_only_note: "完全削除専用 — ゴミ箱モードでは自動スキップされます。",
    cleanup_fda_note: "完全なスキャンにはフルディスクアクセスが必要な場合があります。",
    cleanup_running_warn: "実行中のアプリを検出",

    perf_filter_user: "ユーザー",
    perf_filter_system: "システム",
    perf_agents_title: "ログイン / バックグラウンド項目",
    perf_empty_none_t: "LaunchAgents 未読み込み",
    perf_empty_none_s: "更新を押して ~/Library/LaunchAgents と /Library/LaunchAgents を検査します。",
    perf_empty_flt_t: "一致する項目がありません",
    perf_empty_flt_s: "上のフィルタでユーザーまたはシステム項目を切り替えてください。",
    perf_badge_user: "ユーザー",
    perf_badge_global: "全体",
    perf_badge_apple: "APPLE",
    perf_badge_enabled: "有効",
    perf_badge_disabled: "無効",
    perf_badge_run_at_load: "起動時実行",
    perf_maint_title: "メンテナンスタスク",
    perf_maint_sub: "確認後のみ実行される事前プレビュー付きコマンドです。",
    perf_task_thin_title: "ローカルスナップショット縮小",
    perf_task_thin_desc: "Time Machine に不要なローカル APFS スナップショットを削減させます（要管理者権限の場合あり）。",
    perf_task_dns_title: "DNS キャッシュを消去",
    perf_task_dns_desc: "macOS の DNS リゾルバキャッシュを消去し mDNSResponder に通知します。",
    perf_task_ql_title: "QuickLook キャッシュを再構築",
    perf_task_ql_desc: "Finder の QuickLook サムネイル・プレビューキャッシュを初期化します。",
    perf_why_title: "なぜ RAM 解放や periodic が無いのか？",
    perf_why_body: "macOS はユニファイドメモリを自動管理し、Sequoia で旧 `periodic` スクリプトは廃止されました。有効なコマンドのみを提供します。",
    mon_tab_activity: "プロセスとログ",
    mon_tab_agents: "起動項目と保守",
    mon_live_on: "自動 15秒",
    mon_live_off: "停止中",
    mon_procs_title: "異常プロセス",
    mon_logs_title: "エラーログ・クラッシュ",
    mon_flt_all: "すべて",
    mon_flt_crit: "重大",
    mon_flt_res: "CPU/メモリ",
    mon_flt_hang: "応答/エラー",
    mon_flt_crash: "クラッシュ",
    mon_flt_burst: "ログ多発",
    mon_sev_crit: "重大",
    mon_sev_warn: "警告",
    mon_sev_info: "情報",
    mon_anom_cpu: "高 CPU",
    mon_anom_mem: "高メモリ",
    mon_anom_zombie: "ゾンビ",
    mon_anom_hang: "I/O 停止",
    mon_anom_err_storm: "エラー多発",
    mon_log_crash: "クラッシュ",
    mon_log_hang: "ハング",
    mon_log_cpu: "CPU 超過",
    mon_log_disk: "書込過多",
    mon_log_wakeups: "ウェイク過多",
    mon_log_jetsam: "メモリ圧迫",
    mon_log_burst: "ログ多発",
    mon_badge_protected: "保護対象",
    mon_btn_quit: "終了",
    mon_btn_force_quit: "強制",
    mon_btn_reveal_log: "ログ表示",
    mon_btn_open_cleanup: "清掃",
    mon_btn_open_apps: "アプリ",
    mon_btn_open_agents: "項目",
    mon_solution_lbl: "推奨対処:",
    mon_empty_procs_t: "異常プロセスは検出されませんでした",
    mon_empty_procs_s: "高負荷・ゾンビ・停止中のプロセスはありません。",
    mon_empty_logs_t: "最近のクラッシュやエラーはありません",
    mon_empty_logs_s: "診断レポートと統合ログは静穏です。",
    mon_empty_loading_t: "プロセスとログを確認中...",
    mon_empty_loading_s: "CPU/メモリ異常とエラーログを収集しています。",

    apps_tab_installed: "インストール済",
    apps_tab_orphans: "残留データ",
    apps_filter_user: "ユーザーアプリ",
    apps_filter_running: "実行中",
    apps_filter_system: "システム",
    apps_refresh_both: "アプリと残留を更新",
    apps_search_placeholder: "名前または Bundle ID で検索…",
    apps_search_placeholder_active: "名前または Bundle ID を入力…|",
    apps_empty_loading_t: "アプリを索引化中…",
    apps_empty_loading_s: "バンドルサイズを走査せず Info.plist と Team ID を検査しています。",
    apps_empty_idle_t: "アプリが読み込まれていません",
    apps_empty_idle_s: "更新を押して /Applications と ~/Applications を索引化します。",
    apps_index_btn: "アプリを索引化",
    apps_empty_nomatch_t: "一致するアプリがありません",
    apps_select_prompt_t: "アプリを選択",
    apps_select_prompt_s: "アプリをクリックしてキャッシュ、設定、共有コンテナを表示します。",
    apps_bundle_lbl: "Bundle",
    apps_team_lbl: "チーム",
    apps_sys_warning: "システム/SIP 保護アプリ — アンインストールとリセットは無効です。",
    apps_running_warning: "実行中のアプリです — 終了してから操作してください。",
    apps_loading_fp: "Library 容量と Team-ID 共有コンテナ参照数を計算中…",
    apps_reset_btn: "リセット",
    apps_uninstall_btn: "アンインストール",
    apps_orphans_empty_t: "残留データは見つかりませんでした",
    apps_orphans_empty_s: "更新を押して ~/Library 内の未登録アプリ残留を検索します。",
    apps_select_all_del: "削除可能を全選択",
    apps_clean_orphans: "選択した残留を削除",
    apps_badge_sys: "SYS",
    apps_badge_run: "実行",
    apps_badge_app: "APP",

    clutter_tab_large: "大きな/古いファイル",
    clutter_tab_dupes: "重複ファイル",
    clutter_sort_largest: "大きい順",
    clutter_sort_oldest: "古い順",
    clutter_scan_large: "大きなファイルを検索",
    clutter_min_size: "最小サイズ:",
    clutter_age: "経過:",
    clutter_any_age: "指定なし",
    clutter_sort: "並び:",
    clutter_large_loading_t: "大きな/古いファイルを検索中…",
    clutter_large_loading_s: "iCloud 未取得データをダウンロードせずに最小ヒープで高速走査しています。",
    clutter_large_idle_t: "検索結果がありません",
    clutter_large_idle_s: "対象フォルダ・サイズ・経過条件を選んでスキャンしてください。",
    clutter_delete_perm: "選択項目を完全削除",
    clutter_move_trash: "選択項目をゴミ箱へ",
    clutter_scan_dupes: "重複を検索",
    clutter_dupes_empty_t: "重複ファイルはありません",
    clutter_dupes_empty_s: "検査したファイルのハッシュはすべて一意です（ハードリンク/クラウド除外）。",
    clutter_dupes_loading_t: "4 段階 BLAKE3 重複スキャン中…",
    clutter_dupes_loading_s: "サイズ分類 → 先頭/末尾 4KiB → 128KiB 完全ハッシュ → APFS クローン判定。",
    clutter_dupes_idle_t: "重複スキャン結果がありません",
    clutter_dupes_idle_s: "フォルダと最小サイズを選んで検索（各グループ最低 1 件は必ず保持）。",
    clutter_apfs_clone: "APFS クローン",
    clutter_keep: "保持",
    clutter_clone_tag: "(クローン)",
    clutter_last_copy_msg: "各重複グループには最低 1 件のコピーを残す必要があります。",
    clutter_keep_newest: "余剰を選択（最新を保持）",

    space_mode_split: "分割",
    space_mode_bubbles: "バブル",
    space_mode_list: "リスト",
    space_analyze: "解析",
    space_analyzing: "解析中…",
    space_up: "← 上へ",
    space_no_subdirs_t: "サブフォルダがありません",
    space_no_subdirs_s: "ファイルはこのフォルダ直下にあります。「上へ」で戻ります。",
    space_loading_t: "ディスク使用量を解析中…",
    space_loading_s: "並列 getattrlistbulk(2) でディレクトリツリーを構築しています。",
    space_idle_t: "スペースレンズ準備完了",
    space_idle_s: "上のフォルダを選んで解析を押すとバブル図が表示されます。",
    space_analyze_selected: "選択フォルダを解析",
    space_bubble_hint: "バブルをクリックして下位フォルダを表示",

    rs_audit_title: "監査ログと安全な復元",
    rs_audit_sub: "RENAME_EXCL で原子的に復元します（既存ファイルは上書きしません）。",
    rs_restore_btn: "トランザクションを復元",
    rs_empty_tx: "監査記録はまだありません。ゴミ箱移動の操作がここに JSONL で記録されます。",
    rs_doctor_title: "システム健康と APFS ストレージ",
    rs_rerun_doctor: "再診断",
    rs_capacity_title: "APFS ディスク容量",
    rs_legend_used: "使用済み",
    rs_legend_purgeable: "パージ可能",
    rs_legend_free: "厳密空き",
    rs_kv_macos: "macOS",
    rs_kv_arch: "アーキテクチャ",
    rs_kv_pcores: "P コア数",
    rs_kv_strict_free: "厳密空き容量",
    rs_kv_finder_avail: "Finder 利用可能",
    rs_kv_snapshots: "APFS スナップショット",
    rs_caps_title: "Darwin カーネル安全機能",
    rs_doctor_running: "読み取り専用の macOS 診断を実行中…",
};

const KO: Strings = Strings {
    app_name: "Open Clean Up",
    apfs_safe_tag: "APFS 안전",
    shortcuts_hint: "⌘R 새로고침  •  Esc 취소",
    footer_safe_mode: "APFS 안전 모드 • I1–I12 활성",
    status_ready: "준비됨. 스마트 케어를 실행하거나 모듈을 선택하세요(기본값: 휴지통).",
    status_cancelled: "작업이 취소되었습니다.",
    status_scan_cancelled: "스캔이 취소되었습니다.",
    status_nothing_to_copy: "복사할 항목이 선택되지 않았습니다.",
    status_clipboard_pasted: "앱 검색창에 붙여넣었습니다.",
    status_selected_all_safe: "모든 안전 항목을 선택했습니다.",
    status_selected_all_orphans: "삭제 가능한 잔여 항목을 모두 선택했습니다.",

    menu_file: "파일",
    menu_edit: "편집",
    menu_view: "보기",
    menu_window: "윈도우",
    menu_help: "도움말",
    menu_about: "Open Clean Up 정보",
    menu_language: "언어 / Language",
    menu_services: "서비스",
    menu_hide: "Open Clean Up 가리기",
    menu_hide_others: "기타 가리기",
    menu_show_all: "모두 보기",
    menu_quit: "Open Clean Up 종료",
    menu_run_smart_care: "스마트 케어 스캔",
    menu_refresh: "현재 화면 새로고침",
    menu_cancel_scan: "진행 중인 스캔 취소",
    menu_mode_trash: "삭제 모드: 휴지통으로 이동",
    menu_mode_permanent: "삭제 모드: 영구 삭제",
    menu_show_main_window: "메인 창 보기",
    menu_close_window: "창 닫기",
    menu_cut: "오려두기",
    menu_copy: "복사하기",
    menu_paste: "붙여넣기",
    menu_select_all: "전체 선택",
    menu_minimize: "최소화",
    menu_zoom: "확대/축소",
    menu_toggle_fullscreen: "전체 화면 전환",
    menu_github: "GitHub 열기",
    menu_report_issue: "문제 보고",
    menu_run_doctor: "시스템 진단 (Doctor) 실행",

    about_tagline: "안전 최우선 순수 Rust macOS 디스크 정리 도구",
    about_safety_note: "모든 삭제는 휴지통 이동이 기본이며 RENAME_EXCL 감사 복구와 I1–I12 불변 조건을 강제합니다.",
    about_languages_note: "지원 언어: English • 简体中文 • 日本語 • 한국어 • Español",
    about_open_github: "GitHub 열기",
    common_close: "닫기",

    nav_smart_care: "스마트 케어",
    nav_cleanup: "정리",
    nav_performance: "성능",
    nav_applications: "응용 프로그램",
    nav_my_clutter: "내 잡동사니",
    nav_space_lens: "스페이스 렌즈",
    nav_restore_safety: "복구 및 안전",

    desc_smart_care: "정리, 최적화, 앱, 잡동사니, 시스템 안전을 한 번에 읽기 전용 스캔",
    desc_cleanup: "재생 가능한 캐시, 로그, 개발 캐시 및 브라우저 캐시 스캔",
    desc_performance: "이상 프로세스·오류 로그 감시, LaunchAgents 관리 및 안전 유지관리",
    desc_applications: "앱 전체 구성 분석, 깔끔한 제거 및 잔여 파일 정리",
    desc_my_clutter: "대용량/오래된 파일 및 4단계 BLAKE3 중복 탐색(APFS 복제 보호)",
    desc_space_lens: "대화형 버블과 폴더 드릴다운으로 APFS 저장공간 시각화",
    desc_restore_safety: "RENAME_EXCL로 휴지통 작업을 안전 복구하고 시스템 상태 진단",

    storage_title: "Macintosh HD",
    storage_probing: "확인 중…",
    sip_on: "SIP 켜짐",
    sip_off: "SIP 꺼짐",
    sip_unknown: "SIP …",
    fda_on: "FDA 허용",
    fda_ltd: "FDA 제한",
    fda_unknown: "FDA …",

    common_all: "전체",
    common_scan: "스캔",
    common_scan_again: "다시 스캔",
    common_scanning: "스캔 중…",
    common_refresh: "새로고침",
    common_refreshing: "새로고침 중…",
    common_clear: "지우기",
    common_cancel: "취소",
    common_dismiss: "닫기",
    common_reveal: "위치",
    common_reveal_finder: "Finder에서 보기",
    common_trash: "휴지통",
    common_delete: "삭제",
    common_enable: "활성화",
    common_disable: "비활성화",
    common_review: "검토",
    common_details: "상세 →",
    common_run_ellipsis: "실행…",
    common_unknown: "알 수 없음",
    common_just_now: "방금",
    common_none: "없음",

    root_downloads: "다운로드",
    root_caches: "캐시",
    root_developer: "개발자",
    root_home: "홈",

    tier_safe: "안전",
    tier_mod: "보통",
    tier_risky: "주의",
    tier_info: "정보",
    tier_block: "차단",
    mode_dry_run: "모의 실행",
    mode_trash: "휴지통 이동",
    mode_permanent: "영구 삭제",
    badge_dry_run: "모의 실행 (변경 없음)",
    badge_trash: "휴지통으로 이동",
    badge_permanent: "영구 삭제",
    badge_restore: "복구 (RENAME_EXCL)",
    badge_maintenance: "시스템 유지관리",
    badge_launch_agent: "실행 에이전트",
    badge_quit_proc: "프로세스 종료",
    badge_force_quit: "강제 종료",

    confirm_items: "항목 수",
    confirm_size_apfs: "크기 (APFS)",
    confirm_perm_warning: "영구 삭제는 휴지통을 건너뛰며 되돌릴 수 없습니다.",
    confirm_snapshot_warning: "로컬 APFS 스냅샷이 있어 축소 전까지 제거 가능 공간으로 남을 수 있습니다.",
    confirm_cancel_esc: "취소 (Esc)",
    confirm_restore_btn: "트랜잭션 복구",
    confirm_run_cmd_btn: "명령 실행",
    confirm_delete_perm_btn: "영구 삭제",
    confirm_move_trash_btn: "휴지통으로 이동",

    busy_smart_care: "스마트 케어 스캔 중…",
    busy_smart_scan: "캐시 및 개발 캐시 스캔 중…",
    busy_loading_apps: "앱 및 잔여물 색인 중…",
    busy_exec_smart: "정리 실행 중…",
    busy_uninstall: "앱 제거 중…",
    busy_reset: "앱 초기화 중…",
    busy_orphans: "잔여 파일 제거 중…",
    busy_space_remove: "폴더 제거 중…",
    busy_large_remove: "선택한 대용량 파일 제거 중…",
    busy_dupes_remove: "중복 사본 제거 중…",
    busy_maintenance: "유지관리 명령 실행 중…",

    sc_orb_ready: "준비",
    sc_orb_scan: "스캔",
    sc_orb_scanning: "진행 중",
    sc_orb_safe_junk: "안전 항목",
    sc_orb_apfs_safe: "APFS 안전",
    sc_hero_scanning: "Mac을 안전하게 스캔하고 있습니다…",
    sc_hero_ready_junk: "안전한 정리를 시작할 준비가 되었습니다",
    sc_hero_ready_clean: "Mac이 깨끗하고 양호한 상태입니다",
    sc_hero_idle: "Mac을 빠르고 깨끗하며 검증 가능하게 유지",
    sc_hero_idle_sub: "정리, 앱, 성능, 시스템 상태를 한 번에 읽기 전용으로 검사합니다. 자동 삭제는 절대 없습니다.",
    sc_pill_smart_care: "스마트 케어",
    sc_pill_verified: "I1–I12 검증됨",
    sc_tile_cleanup_idle: "캐시, 개발 부산물 및 브라우저 캐시",
    sc_tile_apps_idle: "전체 구성 및 잔여 파일",
    sc_tile_clutter_cta_idle: "스캔",
    sc_tile_clutter_idle: "대용량/오래된 파일 및 BLAKE3 중복 탐색",
    sc_tile_health_title: "시스템 상태",
    sc_fda_granted: "FDA 허용됨",
    sc_fda_limited: "FDA 제한됨",
    sc_probing_volume: "APFS 볼륨 상태 확인 중…",
    sc_action_idle: "모든 정리는 휴지통 이동이 기본이며 RENAME_EXCL 감사 복구를 지원합니다.",
    sc_open_space_lens: "스페이스 렌즈 열기",

    cat_system_user: "시스템/사용자",
    cat_developer: "개발자",
    cat_browsers: "브라우저",
    cat_trash: "휴지통",
    cleanup_strict_free: "엄격 여유",
    cleanup_finder_avail: "Finder 사용 가능",
    cleanup_max_tier: "최대 등급:",
    cleanup_all_categories: "모든 분류",
    cleanup_tier_safe: "안전",
    cleanup_tier_mod: "보통",
    cleanup_tier_risky: "주의",
    cleanup_empty_filtered_t: "필터와 일치하는 항목 없음",
    cleanup_empty_filtered_s: "최대 등급을 넓히거나 모든 분류를 선택하세요.",
    cleanup_empty_scanning_t: "macOS 캐시 및 개발 캐시 스캔 중…",
    cleanup_empty_scanning_s: "병렬 getattrlistbulk(2) 및 iCloud 미다운로드 보호가 활성입니다.",
    cleanup_empty_idle_t: "정리 결과가 아직 없습니다",
    cleanup_empty_idle_s: "스캔을 눌러 재생 가능한 캐시, 로그, 개발 및 브라우저 캐시를 검사하세요.",
    cleanup_run_scan: "정리 스캔 실행",
    cleanup_manual_heading: "수동 / 정보 항목 (자동 삭제 안 함)",
    cleanup_perm_only_badge: "영구 전용",
    cleanup_mode_trash_btn: "휴지통",
    cleanup_mode_perm_btn: "영구 삭제",
    cleanup_select_all_safe: "안전 항목 전체 선택",
    cleanup_inspector_title: "검사기",
    cleanup_inspector_hint: "항목을 클릭해 경로, APFS 할당 크기 및 안전 정보를 확인하세요.",
    cleanup_kv_rule_id: "규칙 ID",
    cleanup_kv_apfs_alloc: "APFS 할당",
    cleanup_kv_logical: "논리 크기",
    cleanup_kv_files: "파일 수",
    cleanup_kv_age: "경과",
    cleanup_kv_note: "참고",
    cleanup_kv_skipped_run: "실행 중 건너뜀",
    cleanup_kv_skipped_perm: "권한 건너뜀",
    cleanup_kv_elapsed: "소요 시간",
    cleanup_perm_only_note: "영구 삭제 전용 — 휴지통 모드에서 자동 건너뜁니다.",
    cleanup_fda_note: "전체 표시를 위해 전체 디스크 접근 권한이 필요할 수 있습니다.",
    cleanup_running_warn: "실행 중인 앱 감지",

    perf_filter_user: "사용자",
    perf_filter_system: "시스템",
    perf_agents_title: "로그인 및 백그라운드 항목",
    perf_empty_none_t: "LaunchAgents 없음",
    perf_empty_none_s: "새로고침을 눌러 ~/Library/LaunchAgents 및 /Library/LaunchAgents를 검사하세요.",
    perf_empty_flt_t: "일치하는 항목 없음",
    perf_empty_flt_s: "위 필터를 변경해 사용자 또는 시스템 항목을 확인하세요.",
    perf_badge_user: "사용자",
    perf_badge_global: "전역",
    perf_badge_apple: "APPLE",
    perf_badge_enabled: "활성",
    perf_badge_disabled: "비활성",
    perf_badge_run_at_load: "시작 시 실행",
    perf_maint_title: "유지관리 작업",
    perf_maint_sub: "미리보기 확인 후에만 실행되는 선택적 명령입니다.",
    perf_task_thin_title: "로컬 스냅샷 축소",
    perf_task_thin_desc: "Time Machine이 확보 가능한 로컬 APFS 스냅샷을 정리하도록 요청합니다.",
    perf_task_dns_title: "DNS 캐시 비우기",
    perf_task_dns_desc: "macOS DNS 해석기 캐시를 비우고 mDNSResponder에 알립니다.",
    perf_task_ql_title: "QuickLook 캐시 초기화",
    perf_task_ql_desc: "Finder QuickLook 썸네일 및 미리보기 캐시를 재생성합니다.",
    perf_why_title: "RAM 정리 및 periodic이 없는 이유는?",
    perf_why_body: "macOS는 통합 메모리를 자동 관리하며 Sequoia에서 구식 `periodic` 스크립트가 제거되었습니다. 실제 유효한 명령만 제공합니다.",
    mon_tab_activity: "프로세스 및 로그",
    mon_tab_agents: "에이전트 및 유지",
    mon_live_on: "자동 15초",
    mon_live_off: "일시정지",
    mon_procs_title: "이상 프로세스",
    mon_logs_title: "오류 로그 및 크래시",
    mon_flt_all: "전체",
    mon_flt_crit: "심각",
    mon_flt_res: "CPU/메모리",
    mon_flt_hang: "중단/오류",
    mon_flt_crash: "크래시",
    mon_flt_burst: "로그 폭주",
    mon_sev_crit: "심각",
    mon_sev_warn: "경고",
    mon_sev_info: "정보",
    mon_anom_cpu: "고 CPU",
    mon_anom_mem: "고 메모리",
    mon_anom_zombie: "좀비",
    mon_anom_hang: "I/O 대기",
    mon_anom_err_storm: "오류 다발",
    mon_log_crash: "크래시",
    mon_log_hang: "응답없음",
    mon_log_cpu: "CPU 초과",
    mon_log_disk: "디스크 쓰기",
    mon_log_wakeups: "과다 웨이크",
    mon_log_jetsam: "메모리 부족",
    mon_log_burst: "로그 폭주",
    mon_badge_protected: "보호됨",
    mon_btn_quit: "종료",
    mon_btn_force_quit: "강제",
    mon_btn_reveal_log: "리포트",
    mon_btn_open_cleanup: "정리",
    mon_btn_open_apps: "앱 보기",
    mon_btn_open_agents: "에이전트",
    mon_solution_lbl: "권장 조치:",
    mon_empty_procs_t: "모든 프로세스가 정상입니다",
    mon_empty_procs_s: "과도한 CPU·메모리, 좀비 또는 중단된 프로세스가 없습니다.",
    mon_empty_logs_t: "최근 크래시나 오류 로그가 없습니다",
    mon_empty_logs_s: "진단 리포트와 통합 로그가 안정적입니다.",
    mon_empty_loading_t: "프로세스 및 로그 스캔 중...",
    mon_empty_loading_s: "CPU/메모리 이상과 오류 로그를 분석하고 있습니다.",

    apps_tab_installed: "설치된 앱",
    apps_tab_orphans: "잔여물",
    apps_filter_user: "사용자 앱",
    apps_filter_running: "실행 중",
    apps_filter_system: "시스템",
    apps_refresh_both: "앱 및 잔여물 새로고침",
    apps_search_placeholder: "이름 또는 Bundle ID로 검색…",
    apps_search_placeholder_active: "이름 또는 Bundle ID 입력…|",
    apps_empty_loading_t: "설치된 앱 색인 중…",
    apps_empty_loading_s: "번들 크기를 순회하지 않고 Info.plist와 Team ID만 검사합니다.",
    apps_empty_idle_t: "앱이 아직 없습니다",
    apps_empty_idle_s: "새로고침을 눌러 /Applications 및 ~/Applications를 색인하세요.",
    apps_index_btn: "앱 색인",
    apps_empty_nomatch_t: "일치하는 앱 없음",
    apps_select_prompt_t: "앱을 선택하세요",
    apps_select_prompt_s: "앱을 클릭해 캐시, 설정, 컨테이너 및 Team-ID 공유 데이터를 확인하세요.",
    apps_bundle_lbl: "번들",
    apps_team_lbl: "팀",
    apps_sys_warning: "시스템/SIP 보호 앱 — 제거 및 초기화가 비활성화되었습니다.",
    apps_running_warning: "앱이 실행 중입니다 — 종료 후 제거하거나 초기화하세요.",
    apps_loading_fp: "Library 파일 구성 및 Team-ID 그룹 컨테이너 참조 계산 중…",
    apps_reset_btn: "초기화",
    apps_uninstall_btn: "제거",
    apps_orphans_empty_t: "잔여물이 없습니다",
    apps_orphans_empty_s: "새로고침을 눌러 ~/Library의 미설치 앱 잔여물을 검색하세요.",
    apps_select_all_del: "삭제 가능 전체 선택",
    apps_clean_orphans: "선택한 잔여물 정리",
    apps_badge_sys: "시스템",
    apps_badge_run: "실행",
    apps_badge_app: "앱",

    clutter_tab_large: "대용량/오래된 파일",
    clutter_tab_dupes: "중복 파일",
    clutter_sort_largest: "크기 순",
    clutter_sort_oldest: "오래된 순",
    clutter_scan_large: "대용량 파일 스캔",
    clutter_min_size: "최소 크기:",
    clutter_age: "기간:",
    clutter_any_age: "전체",
    clutter_sort: "정렬:",
    clutter_large_loading_t: "대용량 및 오래된 파일 스캔 중…",
    clutter_large_loading_s: "iCloud 다운로드 없이 최소 힙으로 빠르게 탐색합니다.",
    clutter_large_idle_t: "대용량 파일 결과 없음",
    clutter_large_idle_s: "폴더, 최소 크기, 기간을 선택하고 스캔을 누르세요.",
    clutter_delete_perm: "선택 항목 영구 삭제",
    clutter_move_trash: "선택 항목 휴지통으로",
    clutter_scan_dupes: "중복 파일 스캔",
    clutter_dupes_empty_t: "중복 파일 없음",
    clutter_dupes_empty_s: "검사한 모든 파일 해시가 고유합니다(하드링크/클라우드 제외).",
    clutter_dupes_loading_t: "4단계 BLAKE3 중복 스캔 중…",
    clutter_dupes_loading_s: "크기 분류 → 4KiB 앞/뒤 → 128KiB 전체 해시 → APFS 복제 확인.",
    clutter_dupes_idle_t: "중복 스캔 결과 없음",
    clutter_dupes_idle_s: "폴더와 최소 크기를 선택하고 스캔하세요(그룹당 최소 1개 보존).",
    clutter_apfs_clone: "APFS 복제",
    clutter_keep: "보존",
    clutter_clone_tag: "(복제)",
    clutter_last_copy_msg: "모든 중복 그룹에는 최소 1개의 사본을 남겨야 합니다.",
    clutter_keep_newest: "추가분 선택 (최신 유지)",

    space_mode_split: "분할",
    space_mode_bubbles: "버블",
    space_mode_list: "목록",
    space_analyze: "분석",
    space_analyzing: "분석 중…",
    space_up: "← 상위",
    space_no_subdirs_t: "하위 폴더가 없습니다",
    space_no_subdirs_s: "파일이 이 폴더에 바로 있습니다. 상위를 눌러 돌아가세요.",
    space_loading_t: "디스크 사용량 분석 중…",
    space_loading_s: "병렬 getattrlistbulk(2)로 폴더 트리를 구성하고 있습니다.",
    space_idle_t: "스페이스 렌즈 준비됨",
    space_idle_s: "위 폴더를 선택하고 분석을 눌러 APFS 버블을 탐색하세요.",
    space_analyze_selected: "선택 폴더 분석",
    space_bubble_hint: "버블을 클릭해 하위 폴더로 이동",

    rs_audit_title: "감사 로그 및 안전 복구",
    rs_audit_sub: "RENAME_EXCL로 원자적 복구합니다(기존 파일 덮어쓰기 방지).",
    rs_restore_btn: "트랜잭션 복구",
    rs_empty_tx: "아직 감사 기록이 없습니다. 휴지통 이동 작업이 여기에 JSONL로 저장됩니다.",
    rs_doctor_title: "시스템 상태 및 APFS 저장공간",
    rs_rerun_doctor: "다시 진단",
    rs_capacity_title: "APFS 디스크 용량",
    rs_legend_used: "사용됨",
    rs_legend_purgeable: "제거 가능",
    rs_legend_free: "엄격 여유",
    rs_kv_macos: "macOS",
    rs_kv_arch: "아키텍처",
    rs_kv_pcores: "P 코어",
    rs_kv_strict_free: "엄격 여유 공간",
    rs_kv_finder_avail: "Finder 사용 가능",
    rs_kv_snapshots: "APFS 스냅샷",
    rs_caps_title: "Darwin 커널 안전 기능",
    rs_doctor_running: "읽기 전용 macOS 진단 실행 중…",
};

const ES: Strings = Strings {
    app_name: "Open Clean Up",
    apfs_safe_tag: "APFS Seguro",
    shortcuts_hint: "⌘R actualizar  •  Esc cancelar",
    footer_safe_mode: "Modo APFS seguro • I1–I12 activos",
    status_ready: "Listo. Ejecuta Smart Care o elige un módulo (Papelera por defecto).",
    status_cancelled: "Acción cancelada.",
    status_scan_cancelled: "Escaneo cancelado.",
    status_nothing_to_copy: "No hay nada seleccionado para copiar.",
    status_clipboard_pasted: "Texto pegado en el buscador de apps.",
    status_selected_all_safe: "Todos los elementos seguros seleccionados.",
    status_selected_all_orphans: "Todos los huérfanos eliminables seleccionados.",

    menu_file: "Archivo",
    menu_edit: "Editar",
    menu_view: "Ver",
    menu_window: "Ventana",
    menu_help: "Ayuda",
    menu_about: "Acerca de Open Clean Up",
    menu_language: "Idioma / Language",
    menu_services: "Servicios",
    menu_hide: "Ocultar Open Clean Up",
    menu_hide_others: "Ocultar otros",
    menu_show_all: "Mostrar todo",
    menu_quit: "Salir de Open Clean Up",
    menu_run_smart_care: "Ejecutar Smart Care",
    menu_refresh: "Actualizar vista actual",
    menu_cancel_scan: "Cancelar escaneo activo",
    menu_mode_trash: "Modo: Mover a la Papelera",
    menu_mode_permanent: "Modo: Eliminación permanente",
    menu_show_main_window: "Mostrar ventana principal",
    menu_close_window: "Cerrar ventana",
    menu_cut: "Cortar",
    menu_copy: "Copiar",
    menu_paste: "Pegar",
    menu_select_all: "Seleccionar todo",
    menu_minimize: "Minimizar",
    menu_zoom: "Zoom",
    menu_toggle_fullscreen: "Pantalla completa",
    menu_github: "Open Clean Up en GitHub",
    menu_report_issue: "Informar de un problema",
    menu_run_doctor: "Ejecutar diagnóstico (Doctor)",

    about_tagline: "Limpiador macOS seguro escrito en Rust puro",
    about_safety_note: "Toda eliminación usa Papelera por defecto con restauración RENAME_EXCL e invariantes I1–I12.",
    about_languages_note: "Idiomas: English • 简体中文 • 日本語 • 한국어 • Español",
    about_open_github: "Abrir GitHub",
    common_close: "Cerrar",

    nav_smart_care: "Smart Care",
    nav_cleanup: "Limpieza",
    nav_performance: "Rendimiento",
    nav_applications: "Aplicaciones",
    nav_my_clutter: "Archivos extra",
    nav_space_lens: "Mapa espacial",
    nav_restore_safety: "Restaurar",

    desc_smart_care: "Escaneo unificado de basura, optimización, apps, duplicados y salud APFS",
    desc_cleanup: "Analiza cachés regenerables, registros, desarrollo y navegadores",
    desc_performance: "Supervisa procesos anómalos, logs de error, LaunchAgents y mantenimiento",
    desc_applications: "Inspecciona huellas completas, desinstala apps y limpia restos huérfanos",
    desc_my_clutter: "Encuentra archivos grandes/antiguos y duplicados BLAKE3 con protección APFS",
    desc_space_lens: "Explora el almacenamiento APFS con burbujas interactivas",
    desc_restore_safety: "Revierte operaciones de Papelera con RENAME_EXCL y revisa el diagnóstico",

    storage_title: "Macintosh HD",
    storage_probing: "Consultando…",
    sip_on: "SIP Act.",
    sip_off: "SIP Desc.",
    sip_unknown: "SIP …",
    fda_on: "FDA Act.",
    fda_ltd: "FDA Ltd.",
    fda_unknown: "FDA …",

    common_all: "Todo",
    common_scan: "Escanear",
    common_scan_again: "Reescanear",
    common_scanning: "Escaneando…",
    common_refresh: "Actualizar",
    common_refreshing: "Actualizando…",
    common_clear: "Limpiar",
    common_cancel: "Cancelar",
    common_dismiss: "Cerrar",
    common_reveal: "Ver",
    common_reveal_finder: "Mostrar en Finder",
    common_trash: "Papelera",
    common_delete: "Eliminar",
    common_enable: "Activar",
    common_disable: "Desactivar",
    common_review: "Revisar",
    common_details: "Detalles →",
    common_run_ellipsis: "Ejecutar…",
    common_unknown: "desconocido",
    common_just_now: "ahora",
    common_none: "ninguno",

    root_downloads: "Descargas",
    root_caches: "Cachés",
    root_developer: "Desarrollo",
    root_home: "Inicio",

    tier_safe: "SEG.",
    tier_mod: "MOD.",
    tier_risky: "RIESGO",
    tier_info: "INFO",
    tier_block: "BLOQ.",
    mode_dry_run: "Simulacro",
    mode_trash: "Papelera",
    mode_permanent: "Permanente",
    badge_dry_run: "SIMULACRO (SIN CAMBIOS)",
    badge_trash: "MOVER A LA PAPELERA",
    badge_permanent: "ELIMINACIÓN PERMANENTE",
    badge_restore: "RESTAURAR (RENAME_EXCL)",
    badge_maintenance: "MANTENIMIENTO",
    badge_launch_agent: "LAUNCH AGENT",
    badge_quit_proc: "SALIR",
    badge_force_quit: "FORZAR SALIDA",

    confirm_items: "Elementos",
    confirm_size_apfs: "Tamaño (APFS)",
    confirm_perm_warning: "La eliminación permanente omite la Papelera y no se puede deshacer.",
    confirm_snapshot_warning: "Hay instantáneas APFS locales; el espacio puede seguir como Purgable.",
    confirm_cancel_esc: "Cancelar (Esc)",
    confirm_restore_btn: "Restaurar",
    confirm_run_cmd_btn: "Ejecutar",
    confirm_delete_perm_btn: "Eliminar permanentemente",
    confirm_move_trash_btn: "Mover a la Papelera",

    busy_smart_care: "Ejecutando Smart Care…",
    busy_smart_scan: "Escaneando cachés y desarrollo…",
    busy_loading_apps: "Indexando apps y restos…",
    busy_exec_smart: "Ejecutando limpieza…",
    busy_uninstall: "Desinstalando app…",
    busy_reset: "Restableciendo app…",
    busy_orphans: "Eliminando restos huérfanos…",
    busy_space_remove: "Eliminando carpeta…",
    busy_large_remove: "Eliminando archivos grandes…",
    busy_dupes_remove: "Eliminando duplicados…",
    busy_maintenance: "Ejecutando mantenimiento…",

    sc_orb_ready: "LISTO",
    sc_orb_scan: "SCAN",
    sc_orb_scanning: "Escaneando",
    sc_orb_safe_junk: "Seguro",
    sc_orb_apfs_safe: "APFS",
    sc_hero_scanning: "Escaneando tu Mac de forma segura…",
    sc_hero_ready_junk: "Tu Mac está listo para una limpieza segura",
    sc_hero_ready_clean: "Tu Mac se ve limpio y saludable",
    sc_hero_idle: "Mantén tu Mac rápido, limpio y verificable",
    sc_hero_idle_sub: "Ejecuta un escaneo de solo lectura sobre limpieza, apps, rendimiento y salud. Nada se borra automáticamente.",
    sc_pill_smart_care: "SMART CARE",
    sc_pill_verified: "I1–I12 OK",
    sc_tile_cleanup_idle: "Cachés, desarrollo y navegadores",
    sc_tile_apps_idle: "Huellas completas y restos huérfanos",
    sc_tile_clutter_cta_idle: "Escanear",
    sc_tile_clutter_idle: "Archivos grandes/antiguos y duplicados BLAKE3",
    sc_tile_health_title: "Salud del sistema",
    sc_fda_granted: "FDA OK",
    sc_fda_limited: "FDA LTD.",
    sc_probing_volume: "Consultando volumen APFS…",
    sc_action_idle: "Toda limpieza mueve a la Papelera con auditoría RENAME_EXCL.",
    sc_open_space_lens: "Abrir Mapa",

    cat_system_user: "Sistema y usuario",
    cat_developer: "Desarrollo",
    cat_browsers: "Navegadores",
    cat_trash: "Papelera",
    cleanup_strict_free: "Libre estricto",
    cleanup_finder_avail: "Disp. Finder",
    cleanup_max_tier: "Nivel máx.:",
    cleanup_all_categories: "Todas",
    cleanup_tier_safe: "Seguro",
    cleanup_tier_mod: "Moderado",
    cleanup_tier_risky: "Riesgo",
    cleanup_empty_filtered_t: "Sin elementos para estos filtros",
    cleanup_empty_filtered_s: "Amplía el nivel máximo o selecciona Todas.",
    cleanup_empty_scanning_t: "Escaneando cachés de macOS y desarrollo…",
    cleanup_empty_scanning_s: "Usando getattrlistbulk(2) paralelo con protección iCloud.",
    cleanup_empty_idle_t: "Aún sin resultados",
    cleanup_empty_idle_s: "Pulsa Escanear para revisar cachés, registros y navegadores.",
    cleanup_run_scan: "Ejecutar escaneo",
    cleanup_manual_heading: "Manual / Informativo (nunca se borra solo)",
    cleanup_perm_only_badge: "SOLO PERM.",
    cleanup_mode_trash_btn: "Papelera",
    cleanup_mode_perm_btn: "Permanente",
    cleanup_select_all_safe: "Sel. seguros",
    cleanup_inspector_title: "Inspector",
    cleanup_inspector_hint: "Haz clic en una fila para ver su ruta, tamaño APFS y metadatos.",
    cleanup_kv_rule_id: "Regla",
    cleanup_kv_apfs_alloc: "APFS asignado",
    cleanup_kv_logical: "Tamaño lógico",
    cleanup_kv_files: "Archivos",
    cleanup_kv_age: "Antigüedad",
    cleanup_kv_note: "Nota",
    cleanup_kv_skipped_run: "Omitidos en uso",
    cleanup_kv_skipped_perm: "Omitidos permisos",
    cleanup_kv_elapsed: "Tiempo",
    cleanup_perm_only_note: "Solo eliminación permanente — se omite en modo Papelera.",
    cleanup_fda_note: "Puede requerir Acceso total al disco.",
    cleanup_running_warn: "App en ejecución",

    perf_filter_user: "Usuario",
    perf_filter_system: "Sistema",
    perf_agents_title: "Elementos de inicio y fondo",
    perf_empty_none_t: "Sin LaunchAgents",
    perf_empty_none_s: "Pulsa Actualizar para revisar ~/Library/LaunchAgents y /Library/LaunchAgents.",
    perf_empty_flt_t: "Sin coincidencias",
    perf_empty_flt_s: "Cambia el filtro superior para ver otros agentes.",
    perf_badge_user: "USUARIO",
    perf_badge_global: "GLOBAL",
    perf_badge_apple: "APPLE",
    perf_badge_enabled: "ACTIVO",
    perf_badge_disabled: "INACTIVO",
    perf_badge_run_at_load: "AL INICIAR",
    perf_maint_title: "Mantenimiento",
    perf_maint_sub: "Comandos opcionales previsualizados antes de ejecutarse.",
    perf_task_thin_title: "Reducir instantáneas",
    perf_task_thin_desc: "Pide a Time Machine reducir instantáneas APFS locales (puede requerir admin).",
    perf_task_dns_title: "Vaciar caché DNS",
    perf_task_dns_desc: "Limpia la caché DNS de macOS y avisa a mDNSResponder.",
    perf_task_ql_title: "Reiniciar caché QuickLook",
    perf_task_ql_desc: "Reconstruye las miniaturas y vistas previas de Finder.",
    perf_why_title: "¿Por qué no hay purga de RAM ni periodic?",
    perf_why_body: "macOS gestiona la memoria unificada solo, y Apple eliminó `periodic` en Sequoia. Solo incluimos comandos reales y eficaces.",
    mon_tab_activity: "Actividad y logs",
    mon_tab_agents: "LaunchAgents y mant.",
    mon_live_on: "Auto 15s",
    mon_live_off: "Pausado",
    mon_procs_title: "Procesos anómalos",
    mon_logs_title: "Logs de error y fallos",
    mon_flt_all: "Todo",
    mon_flt_crit: "Crítico",
    mon_flt_res: "CPU/RAM",
    mon_flt_hang: "Bloqueos",
    mon_flt_crash: "Fallos",
    mon_flt_burst: "Ráfagas",
    mon_sev_crit: "CRÍTICO",
    mon_sev_warn: "AVISO",
    mon_sev_info: "INFO",
    mon_anom_cpu: "CPU ALTO",
    mon_anom_mem: "RAM ALTA",
    mon_anom_zombie: "ZOMBI",
    mon_anom_hang: "I/O LENTO",
    mon_anom_err_storm: "ERRORES",
    mon_log_crash: "FALLO",
    mon_log_hang: "CUELGUE",
    mon_log_cpu: "LÍM. CPU",
    mon_log_disk: "ESCRITURA",
    mon_log_wakeups: "WAKEUPS",
    mon_log_jetsam: "JETSAM",
    mon_log_burst: "RÁFAGA",
    mon_badge_protected: "PROTEGIDO",
    mon_btn_quit: "Salir",
    mon_btn_force_quit: "Forzar",
    mon_btn_reveal_log: "Ver log",
    mon_btn_open_cleanup: "Limpieza",
    mon_btn_open_apps: "Apps",
    mon_btn_open_agents: "Agentes",
    mon_solution_lbl: "Solución:",
    mon_empty_procs_t: "Todos los procesos están sanos",
    mon_empty_procs_s: "No hay procesos con CPU/RAM altos, zombis ni bloqueados.",
    mon_empty_logs_t: "Sin fallos ni ráfagas recientes",
    mon_empty_logs_s: "DiagnosticReports y Unified Log están tranquilos.",
    mon_empty_loading_t: "Analizando procesos y logs...",
    mon_empty_loading_s: "Revisando CPU/RAM, informes y registros de error.",

    apps_tab_installed: "Apps instaladas",
    apps_tab_orphans: "Huérfanos",
    apps_filter_user: "Usuario",
    apps_filter_running: "Activas",
    apps_filter_system: "Sistema",
    apps_refresh_both: "Actualizar apps y restos",
    apps_search_placeholder: "Clic para filtrar por nombre o Bundle ID…",
    apps_search_placeholder_active: "Escribe nombre o Bundle ID…|",
    apps_empty_loading_t: "Indexando aplicaciones…",
    apps_empty_loading_s: "Leyendo Info.plist y Team ID sin recorrer todo el paquete.",
    apps_empty_idle_t: "Aún no hay apps",
    apps_empty_idle_s: "Pulsa Actualizar para indexar /Applications y ~/Applications.",
    apps_index_btn: "Indexar apps",
    apps_empty_nomatch_t: "Sin coincidencias",
    apps_select_prompt_t: "Selecciona una app",
    apps_select_prompt_s: "Haz clic en una app para ver cachés, preferencias y contenedores compartidos.",
    apps_bundle_lbl: "Bundle",
    apps_team_lbl: "Equipo",
    apps_sys_warning: "App del sistema/SIP — desinstalar y restablecer desactivados.",
    apps_running_warning: "La app está abierta — ciérrala antes de continuar.",
    apps_loading_fp: "Calculando huella en Library y contenedores Team-ID…",
    apps_reset_btn: "Restablecer",
    apps_uninstall_btn: "Desinstalar",
    apps_orphans_empty_t: "Sin restos huérfanos",
    apps_orphans_empty_s: "Actualiza para buscar restos de apps desinstaladas en ~/Library.",
    apps_select_all_del: "Sel. eliminables",
    apps_clean_orphans: "Limpiar huérfanos",
    apps_badge_sys: "SIS",
    apps_badge_run: "ACT",
    apps_badge_app: "APP",

    clutter_tab_large: "Grandes y antiguos",
    clutter_tab_dupes: "Duplicados",
    clutter_sort_largest: "Más grandes",
    clutter_sort_oldest: "Más antiguos",
    clutter_scan_large: "Buscar grandes",
    clutter_min_size: "Tamaño mín.:",
    clutter_age: "Edad:",
    clutter_any_age: "Todas",
    clutter_sort: "Orden:",
    clutter_large_loading_t: "Buscando archivos grandes y antiguos…",
    clutter_large_loading_s: "Sin descargas de iCloud mediante montículos mínimos acotados.",
    clutter_large_idle_t: "Aún sin resultados",
    clutter_large_idle_s: "Elige carpeta, tamaño y antigüedad, y pulsa Buscar grandes.",
    clutter_delete_perm: "Eliminar permanente",
    clutter_move_trash: "Mover a Papelera",
    clutter_scan_dupes: "Buscar duplicados",
    clutter_dupes_empty_t: "Sin duplicados",
    clutter_dupes_empty_s: "Todos los hashes son únicos (se excluyen enlaces duros e iCloud).",
    clutter_dupes_loading_t: "Escaneo BLAKE3 en 4 etapas…",
    clutter_dupes_loading_s: "Tamaño → 4 KiB inicio/fin → 128 KiB hash → clones APFS.",
    clutter_dupes_idle_t: "Aún sin duplicados",
    clutter_dupes_idle_s: "Elige carpeta y tamaño mínimo (siempre conserva ≥ 1 copia).",
    clutter_apfs_clone: "CLON APFS",
    clutter_keep: "CONSERVAR",
    clutter_clone_tag: "(clon)",
    clutter_last_copy_msg: "Debe conservarse al menos 1 copia en cada grupo.",
    clutter_keep_newest: "Sel. extras (mant. nuevo)",

    space_mode_split: "Dividido",
    space_mode_bubbles: "Burbujas",
    space_mode_list: "Lista",
    space_analyze: "Analizar",
    space_analyzing: "Analizando…",
    space_up: "← Subir",
    space_no_subdirs_t: "Sin subcarpetas",
    space_no_subdirs_s: "Los archivos están directamente aquí. Pulsa Subir para volver.",
    space_loading_t: "Analizando uso de disco…",
    space_loading_s: "Construyendo el árbol con getattrlistbulk(2) paralelo.",
    space_idle_t: "Mapa espacial listo",
    space_idle_s: "Elige una carpeta y pulsa Analizar para explorar burbujas APFS.",
    space_analyze_selected: "Analizar carpeta",
    space_bubble_hint: "Clic en una burbuja para abrirla",

    rs_audit_title: "Auditoría y restauración segura",
    rs_audit_sub: "Restaura con RENAME_EXCL atómico (nunca sobrescribe archivos existentes).",
    rs_restore_btn: "Restaurar",
    rs_empty_tx: "Sin transacciones aún. Las operaciones a Papelera se registran en JSONL aquí.",
    rs_doctor_title: "Salud del sistema y APFS",
    rs_rerun_doctor: "Re-diagnosticar",
    rs_capacity_title: "Capacidad de disco APFS",
    rs_legend_used: "Usado",
    rs_legend_purgeable: "Purgable",
    rs_legend_free: "Libre estricto",
    rs_kv_macos: "macOS",
    rs_kv_arch: "Arquitectura",
    rs_kv_pcores: "Núcleos P",
    rs_kv_strict_free: "Libre estricto",
    rs_kv_finder_avail: "Disp. Finder",
    rs_kv_snapshots: "Instantáneas APFS",
    rs_caps_title: "Capacidades de seguridad Darwin",
    rs_doctor_running: "Ejecutando diagnóstico de solo lectura…",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_from_code_handles_regional_and_posix_variants() {
        assert_eq!(Locale::from_code("en"), Some(Locale::En));
        assert_eq!(Locale::from_code("en-US"), Some(Locale::En));
        assert_eq!(Locale::from_code("en_GB.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::from_code("zh"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_code("zh-CN"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_code("zh_CN.UTF-8"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_code("zh-Hans-CN"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_code("ja-JP"), Some(Locale::Ja));
        assert_eq!(Locale::from_code("ko_KR.UTF-8"), Some(Locale::Ko));
        assert_eq!(Locale::from_code("es-419"), Some(Locale::Es));
        assert_eq!(Locale::from_code("es-ES"), Some(Locale::Es));
        assert_eq!(Locale::from_code(""), None);
        assert_eq!(Locale::from_code("fr-FR"), None);
    }

    #[test]
    fn locale_next_cycles_through_all_five() {
        let mut cur = Locale::En;
        let mut seen = Vec::new();
        for _ in 0..5 {
            seen.push(cur);
            cur = cur.next();
        }
        assert_eq!(seen, Locale::ALL);
        assert_eq!(cur, Locale::En);
    }

    #[test]
    fn all_five_tables_have_non_empty_and_distinct_labels() {
        let titles: Vec<&str> = Locale::ALL.iter().map(|l| l.t().menu_quit).collect();
        assert_eq!(titles.len(), 5);
        for loc in Locale::ALL {
            let t = loc.t();
            assert!(!t.menu_file.is_empty());
            assert!(!t.menu_edit.is_empty());
            assert!(!t.menu_view.is_empty());
            assert!(!t.menu_window.is_empty());
            assert!(!t.menu_help.is_empty());
            assert!(!t.nav_cleanup.is_empty());
            assert!(!t.status_ready.is_empty());
            assert!(!t.confirm_cancel_esc.is_empty());
        }
        let mut uniq = titles.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), 5, "menu_quit should be distinct across locales");
    }

    #[test]
    fn rule_name_translates_and_falls_back_cleanly() {
        assert_eq!(Locale::En.rule_name("user-app-caches", "User Application Caches"), "User Application Caches");
        assert_eq!(Locale::ZhCn.rule_name("user-app-caches", "User Application Caches"), "用户应用缓存");
        assert_eq!(Locale::Ja.rule_name("npm-cache", "npm Cache"), "npm キャッシュ");
        assert_eq!(Locale::Ko.rule_name("safari-cache", "Safari Browser Cache"), "Safari 캐시");
        assert_eq!(Locale::Es.rule_name("homebrew-cache", "Homebrew Download Cache"), "Caché de descargas de Homebrew");
        assert_eq!(Locale::ZhCn.rule_name("unknown-custom-rule", "Custom Fallback"), "Custom Fallback");
    }

    #[test]
    fn all_five_locales_cover_monitor_recommendations_and_summaries() {
        use ocu_core::monitor::{AbnormalProcess, Recommendation};
        let recs = [
            RecommendationId::InspectOrQuitHighCpu,
            RecommendationId::RestartOrResetHighMemory,
            RecommendationId::InspectZombieParent,
            RecommendationId::CheckDiskOrNetworkForHang,
            RecommendationId::SpotlightReindexHint,
            RecommendationId::ClearAppCachesOrReset,
            RecommendationId::CheckCrashLogsAndUpdateApp,
            RecommendationId::ReduceOpenTabsOrHelpers,
            RecommendationId::CheckMemoryPressureCloseHeavyApps,
            RecommendationId::DisableFaultyLaunchAgent,
            RecommendationId::InspectSystemDaemonErrorBurst,
            RecommendationId::ThinSnapshotsOrFreeDiskSpace,
        ];
        let anomalies = [
            ProcessAnomalyKind::HighCpu,
            ProcessAnomalyKind::HighMemory,
            ProcessAnomalyKind::Zombie,
            ProcessAnomalyKind::UninterruptibleHang,
            ProcessAnomalyKind::ErrorStorm,
        ];
        let log_kinds = [
            LogEventKind::Crash,
            LogEventKind::HangOrSpin,
            LogEventKind::CpuResource,
            LogEventKind::DiskWrites,
            LogEventKind::Wakeups,
            LogEventKind::MemoryJetsam,
            LogEventKind::UnifiedError,
        ];

        for loc in Locale::ALL {
            for id in recs {
                assert!(!loc.recommendation_title(id).is_empty());
                assert!(!loc.recommendation_steps(id).is_empty());
            }
            for kind in log_kinds {
                assert!(!loc.log_kind_label(kind).is_empty());
            }
            for anomaly in anomalies {
                assert!(!loc.anomaly_label(anomaly).is_empty());
                let sample = AbnormalProcess {
                    pid: 1234,
                    ppid: 1,
                    uid: 501,
                    name: "Demo".to_string(),
                    app_name: None,
                    executable_path: None,
                    state: if anomaly == ProcessAnomalyKind::Zombie {
                        "Z".to_string()
                    } else {
                        "R".to_string()
                    },
                    cpu_percent: 120.0,
                    rss_bytes: 512 * 1024 * 1024,
                    memory_percent: 3.1,
                    elapsed: "00:45".to_string(),
                    is_system_protected: false,
                    anomaly,
                    severity: AlertSeverity::Warning,
                    recent_error_count: 15,
                    recent_crash_count: 1,
                    summary: String::new(),
                    recommendation: Recommendation {
                        id: RecommendationId::InspectOrQuitHighCpu,
                        title: String::new(),
                        steps: String::new(),
                        command_hint: None,
                    },
                };
                assert!(!loc.fmt_mon_process_summary(&sample).is_empty());
            }
            assert!(!loc.fmt_confirm_terminate_title(false, "Demo").is_empty());
            assert!(!loc.fmt_confirm_terminate_title(true, "Demo").is_empty());
            assert!(
                !loc.fmt_confirm_terminate_summary(false, "Demo", 1234, "detail")
                    .is_empty()
            );
            assert!(
                !loc.fmt_confirm_terminate_summary(true, "Demo", 1234, "detail")
                    .is_empty()
            );
        }
    }
}
