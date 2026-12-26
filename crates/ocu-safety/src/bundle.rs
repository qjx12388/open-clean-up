//! macOS signed bundle integrity protection (Safety Invariant I9).
//!
//! On Apple Silicon macOS, AMFI enforces mandatory code signatures and Gatekeeper/TCC rely
//! on `Contents/_CodeSignature/CodeResources` and embedded Mach-O `CodeDirectory` hashes.
//! Deleting *any* file inside a `.app`, `.framework`, `.appex`, `.xpc`, `.kext`, `.dext`,
//! or `.plugin` bundle (such as `.lproj` localizations or thinning Universal Mach-Os with
//! `lipo`) invalidates signatures, causes `SIGKILL (Code Signature Invalid)`, and breaks TCC
//! privacy grants.
//!
//! Therefore, mutations *inside* any signed bundle are unconditionally forbidden. Whole-bundle
//! uninstallation of a user-selected third-party `.app` is permitted ONLY at the exact `.app`
//! root under `DeleteScope::UninstallApp`.

use crate::normalize::normalize_component;
use std::path::{Component, Path, PathBuf};

/// Lowercase bundle suffixes whose interior files must NEVER be individually deleted or modified.
pub const PROTECTED_BUNDLE_SUFFIXES: &[&str] = &[
    ".app",
    ".framework",
    ".appex",
    ".xpc",
    ".kext",
    ".dext",
    ".plugin",
];

/// Return `true` if `path` has ANY proper ancestor component ending in a protected macOS bundle
/// extension (`.app`, `.framework`, `.appex`, `.xpc`, `.kext`, `.dext`, `.plugin`), matched
/// case-insensitively with NFC normalization.
///
/// Note that the final component itself is NOT treated as an ancestor, so `/Applications/Foo.app`
/// returns `false` (allowing whole-bundle uninstall at the exact `.app` root), whereas
/// `/Applications/Foo.app/Contents/Resources/fr.lproj/Main.strings` returns `true`.
pub fn has_signed_bundle_ancestor(path: &Path) -> bool {
    let mut normal_comps = path.components().filter_map(|c| match c {
        Component::Normal(s) => Some(s),
        _ => None,
    });

    // Peek ahead by one so we inspect every proper ancestor (excluding the final component).
    let Some(mut prev) = normal_comps.next() else {
        return false;
    };
    for next in normal_comps {
        if is_protected_bundle_name(&prev.to_string_lossy()) {
            return true;
        }
        prev = next;
    }
    false
}

/// Return `true` if `path` is an exact `.app` bundle root (final component ends in `.app`
/// case-insensitively and has no enclosing signed bundle ancestor).
pub fn is_app_bundle_root(path: &Path) -> bool {
    if has_signed_bundle_ancestor(path) {
        return false;
    }
    let Some(name) = path.file_name() else {
        return false;
    };
    let norm = normalize_component(&name.to_string_lossy());
    norm.len() > ".app".len() && norm.ends_with(".app")
}

/// If `path` is an `.app` bundle or resides inside one (e.g. an executable path like
/// `/Applications/Google Chrome.app/Contents/Frameworks/.../Helper.app/Contents/MacOS/Helper`),
/// return the **outermost** `.app` bundle root path.
pub fn enclosing_app_bundle(path: &Path) -> Option<PathBuf> {
    let mut acc = PathBuf::new();
    for comp in path.components() {
        acc.push(comp.as_os_str());
        if let Component::Normal(seg) = comp {
            let norm = normalize_component(&seg.to_string_lossy());
            if norm.len() > ".app".len() && norm.ends_with(".app") {
                return Some(acc);
            }
        }
    }
    None
}

/// Extract the human-readable `.app` bundle stem (e.g. `"Google Chrome"` from
/// `/Applications/Google Chrome.app`).
pub fn app_bundle_stem(bundle_root: &Path) -> Option<String> {
    let name = bundle_root.file_name()?.to_string_lossy();
    let lower = normalize_component(&name);
    if lower.len() > ".app".len() && lower.ends_with(".app") {
        let stem_len = name.len().saturating_sub(".app".len());
        Some(name[..stem_len].to_string())
    } else {
        None
    }
}

fn is_protected_bundle_name(name: &str) -> bool {
    let norm = normalize_component(name);
    PROTECTED_BUNDLE_SUFFIXES
        .iter()
        .any(|suffix| norm.len() > suffix.len() && norm.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_interior_of_signed_bundles() {
        assert!(has_signed_bundle_ancestor(Path::new(
            "/Applications/Safari.app/Contents/Resources/ar.lproj/Main.strings"
        )));
        assert!(has_signed_bundle_ancestor(Path::new(
            "/Applications/IntelliJ IDEA.APP/Contents/Frameworks/CEF.framework/Resources/af.lproj/locale.pak"
        )));
        assert!(has_signed_bundle_ancestor(Path::new(
            "/Library/Audio/Plug-Ins/HAL/Driver.plugin/Contents/MacOS/Driver"
        )));
        assert!(has_signed_bundle_ancestor(Path::new(
            "/Library/SystemExtensions/Foo.dext/Contents/Info.plist"
        )));
        assert!(has_signed_bundle_ancestor(Path::new(
            "/Applications/Foo.app/Contents/XPCServices/Helper.xpc/Contents/MacOS/Helper"
        )));
        assert!(has_signed_bundle_ancestor(Path::new(
            "/Applications/Foo.app/Contents/PlugIns/Ext.appex/Contents/Info.plist"
        )));
        assert!(has_signed_bundle_ancestor(Path::new(
            "/Library/Extensions/Driver.kext/Contents/MacOS/Driver"
        )));
    }

    #[test]
    fn distinguishes_app_root_from_interior() {
        assert!(!has_signed_bundle_ancestor(Path::new(
            "/Applications/Slack.app"
        )));
        assert!(is_app_bundle_root(Path::new("/Applications/Slack.app")));
        assert!(is_app_bundle_root(Path::new("/Applications/SLACK.APP")));
        assert!(!is_app_bundle_root(Path::new(
            "/Applications/Outer.app/Contents/Helpers/Inner.app"
        )));
        assert!(!is_app_bundle_root(Path::new("/Applications/.app")));
    }

    #[test]
    fn extracts_outermost_app_bundle() {
        let helper = Path::new(
            "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
        );
        assert_eq!(
            enclosing_app_bundle(helper),
            Some(PathBuf::from("/Applications/Google Chrome.app"))
        );
        assert_eq!(
            app_bundle_stem(Path::new("/Applications/Google Chrome.app")),
            Some("Google Chrome".to_string())
        );
    }
}
