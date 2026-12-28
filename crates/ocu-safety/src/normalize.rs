//! Unicode normalization (NFC) and full Unicode case-folding for macOS APFS policy keys.
//!
//! Default macOS APFS is both case-insensitive (full Unicode case folding, e.g. `ß` <-> `ss`)
//! and normalization-insensitive on lookup (NFC `é` U+00E9 and NFD `e\u{0301}` resolve to the
//! same inode). Comparing raw UTF-8 byte sequences against denylists allows trivial bypasses
//! (see CERT/CC VU#604762). Every path comparison in `ocu-safety` MUST go through this module.

use std::path::Path;
use unicode_normalization::UnicodeNormalization;

/// Known macOS firmlink roots on `/System/Volumes/Data` (verified from `/usr/share/firmlinks`).
/// Used as a lexical defense-in-depth layer *on top of* kernel `fcntl(F_GETPATH)`.
#[cfg(target_os = "macos")]
const KNOWN_FIRMLINK_PREFIXES: &[&str] = &[
    "appleinternal",
    "applications",
    "cores",
    "library",
    "opt",
    "pkg",
    "private",
    "system/library/assets",
    "system/library/assetsv2",
    "system/library/caches",
    "system/library/coreservices/coretypes.bundle/contents/library",
    "system/library/preinstalledassets",
    "system/library/preinstalledassetsv2",
    "system/library/speech",
    "users",
    "usr/libexec/cups",
    "usr/local",
    "usr/share/snmp",
    "volumes",
];

/// Append a single NFC + full-Unicode-case-folded path component onto `out` without
/// intermediate allocations on the ASCII hot path.
///
/// For ASCII strings (`0x00..=0x7F`), NFC is the identity transform and Unicode full
/// case-folding (C + F) is identical to `to_ascii_lowercase()`.
pub fn append_normalized_component(s: &str, out: &mut String) {
    if s.is_ascii() {
        out.reserve(s.len());
        for b in s.bytes() {
            out.push(b.to_ascii_lowercase() as char);
        }
        return;
    }
    let mut folded = String::with_capacity(s.len());
    for ch in s.nfc() {
        unicode_casefold_char(ch, &mut folded);
    }
    for ch in folded.nfc() {
        out.push(ch);
    }
}

/// Normalize a single path component or identifier using NFC normalization followed by
/// full Unicode case-folding (Unicode `CaseFolding.txt` C + F mappings) and final NFC.
pub fn normalize_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    append_normalized_component(s, &mut out);
    out
}

/// Normalize a filesystem path into a canonical case-folded NFC policy key suitable for
/// conservative denylist evaluation on both case-insensitive and case-sensitive APFS volumes.
///
/// Transformations performed:
/// 1. Converts to UTF-8 (lossy fallback only for non-UTF-8 sequences), collapses repeated `/`,
///    and strips trailing `/` (preserving `"/"` for root).
/// 2. Applies NFC + full Unicode case folding (`ß`/`ẞ` -> `ss`, `ς` -> `σ`, `İ` -> `i\u{0307}`,
///    ligatures `ﬀ`..`ﬆ`, etc.) + final NFC.
/// 3. Lexically collapses macOS root symlink aliases (`/var`, `/tmp`, `/etc` -> `/private/...`)
///    and `/system/volumes/data/<firmlink>` -> `/<firmlink>` so even pre-open string checks
///    cannot be bypassed by firmlink or symlink aliases.
pub fn normalize_policy_key(path: &Path) -> String {
    let raw_cow = path.to_string_lossy();
    // Normalize Windows separators and extended-length `\\?\` / `//?/` prefixes.
    let replaced = raw_cow.replace('\\', "/");
    let raw = if let Some(rest) = replaced.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = replaced.strip_prefix("//?/") {
        rest.to_string()
    } else {
        replaced
    };
    let is_abs = raw.starts_with('/');

    let mut parts: Vec<String> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        parts.push(normalize_component(seg));
    }

    if !is_abs {
        return parts.join("/");
    }

    if parts.is_empty() {
        return "/".to_string();
    }

    let mut key = String::with_capacity(raw.len() + 16);
    for p in &parts {
        key.push('/');
        key.push_str(p);
    }

    #[cfg(target_os = "macos")]
    {
        canonicalize_macos_lexical_aliases(&key)
    }
    #[cfg(not(target_os = "macos"))]
    {
        key
    }
}

/// Collapse macOS well-known root symlink aliases (`/var`, `/tmp`, `/etc`) and Data-volume
/// firmlink prefixes (`/system/volumes/data/<firmlink>`) on an already-normalized lowercase key.
#[cfg(target_os = "macos")]
pub(crate) fn canonicalize_macos_lexical_aliases(key: &str) -> String {
    // 1. Collapse `/system/volumes/data/<firmlink>...` -> `/<firmlink>...`
    let after_firmlink = if let Some(rest) = key.strip_prefix("/system/volumes/data/") {
        if KNOWN_FIRMLINK_PREFIXES
            .iter()
            .any(|prefix| is_same_or_descendant_rel(rest, prefix))
        {
            format!("/{rest}")
        } else {
            key.to_string()
        }
    } else {
        key.to_string()
    };

    // 2. Collapse root symlinks `/var`, `/tmp`, `/etc` -> `/private/{var,tmp,etc}`.
    for alias in ["/var", "/tmp", "/etc"] {
        if after_firmlink == alias {
            return format!("/private{alias}");
        }
        if let Some(rest) = after_firmlink
            .strip_prefix(alias)
            .and_then(|s| s.strip_prefix('/'))
        {
            return format!("/private{alias}/{rest}");
        }
    }

    after_firmlink
}

/// Return `true` if `candidate` equals `prefix` or is a strict descendant beneath `prefix`
/// on a `/` component boundary. Both inputs must be normalized policy keys.
#[inline]
pub fn is_same_or_descendant(candidate: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return candidate.starts_with('/');
    }
    if candidate == prefix {
        return true;
    }
    candidate.len() > prefix.len()
        && candidate.starts_with(prefix)
        && candidate.as_bytes()[prefix.len()] == b'/'
}

/// Return `true` if `candidate` is a strict descendant beneath `prefix` (never equal).
#[inline]
pub fn is_strict_descendant(candidate: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return candidate.starts_with('/') && candidate.len() > 1;
    }
    candidate.len() > prefix.len()
        && candidate.starts_with(prefix)
        && candidate.as_bytes()[prefix.len()] == b'/'
}

#[inline]
#[cfg(target_os = "macos")]
fn is_same_or_descendant_rel(candidate: &str, prefix: &str) -> bool {
    if candidate == prefix {
        return true;
    }
    candidate.len() > prefix.len()
        && candidate.starts_with(prefix)
        && candidate.as_bytes()[prefix.len()] == b'/'
}

/// Full Unicode case-folding (Unicode Standard `CaseFolding.txt` status C + F) for a single
/// scalar value, ensuring APFS/Unicode casefold equivalences (`ß` -> `ss`, `ẞ` -> `ss`,
/// `ς` -> `σ`, `İ` -> `i\u{0307}`, ligatures, Greek symbol variants, Kelvin/Angstrom/Ohm, etc.)
/// fold identically.
fn unicode_casefold_char(ch: char, out: &mut String) {
    match ch {
        // Latin Sharp S (lowercase & uppercase) -> "ss"
        '\u{00DF}' | '\u{1E9E}' => out.push_str("ss"),
        // Micro sign -> Greek small letter mu
        '\u{00B5}' => out.push('\u{03BC}'),
        // Latin capital letter I with dot above -> 'i' + combining dot above
        '\u{0130}' => out.push_str("i\u{0307}"),
        // Latin small letter N preceded by apostrophe
        '\u{0149}' => out.push_str("\u{02BC}n"),
        // Latin small letter long S -> 's'
        '\u{017F}' => out.push('s'),
        // Latin small letter J with caron
        '\u{01F0}' => out.push_str("j\u{030C}"),
        // Combining Greek ypogegrammeni -> iota
        '\u{0345}' => out.push('\u{03B9}'),
        // Greek small letter final sigma -> small letter sigma
        '\u{03C2}' => out.push('\u{03C3}'),
        // Greek small letters with dialytika and tonos
        '\u{0390}' => out.push_str("\u{03B9}\u{0308}\u{0301}"),
        '\u{03B0}' => out.push_str("\u{03C5}\u{0308}\u{0301}"),
        // Greek symbol variants
        '\u{03D0}' => out.push('\u{03B2}'),
        '\u{03D1}' => out.push('\u{03B8}'),
        '\u{03D5}' => out.push('\u{03C6}'),
        '\u{03D6}' => out.push('\u{03C0}'),
        '\u{03F0}' => out.push('\u{03BA}'),
        '\u{03F1}' => out.push('\u{03C1}'),
        '\u{03F5}' => out.push('\u{03B5}'),
        // Latin small letter long S with dot above -> small S with dot above
        '\u{1E9B}' => out.push('\u{1E61}'),
        // Latin small letters with line below / caron / ring above (F mappings)
        '\u{1E96}' => out.push_str("h\u{0331}"),
        '\u{1E97}' => out.push_str("t\u{0308}"),
        '\u{1E98}' => out.push_str("w\u{030A}"),
        '\u{1E99}' => out.push_str("y\u{030A}"),
        '\u{1E9A}' => out.push_str("a\u{02BE}"),
        // Kelvin / Angstrom / Ohm compatibility characters
        '\u{2126}' => out.push('\u{03C9}'),
        '\u{212A}' => out.push('k'),
        '\u{212B}' => out.push('\u{00E5}'),
        // Armenian small ligatures
        '\u{0587}' => out.push_str("\u{0565}\u{0582}"),
        '\u{FB13}' => out.push_str("\u{0574}\u{0576}"),
        '\u{FB14}' => out.push_str("\u{0574}\u{0565}"),
        '\u{FB15}' => out.push_str("\u{0574}\u{056B}"),
        '\u{FB16}' => out.push_str("\u{057E}\u{0576}"),
        '\u{FB17}' => out.push_str("\u{0574}\u{056D}"),
        // Latin typographic ligatures (FB00..FB06)
        '\u{FB00}' => out.push_str("ff"),
        '\u{FB01}' => out.push_str("fi"),
        '\u{FB02}' => out.push_str("fl"),
        '\u{FB03}' => out.push_str("ffi"),
        '\u{FB04}' => out.push_str("ffl"),
        '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
        // Default: standard Rust Unicode per-char lowercase (avoids context-sensitive final sigma)
        other => {
            for lower in other.to_lowercase() {
                out.push(lower);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ascii_case_and_unicode_casefold() {
        assert_eq!(
            normalize_policy_key(Path::new("/Users/Alice/LIBRARY/KeyChains/")),
            "/users/alice/library/keychains"
        );
        assert_eq!(
            normalize_policy_key(Path::new("/Users/Alice/Straße")),
            normalize_policy_key(Path::new("/Users/Alice/STRASSE"))
        );
        assert_eq!(
            normalize_policy_key(Path::new("/Users/Alice/STRAẞE")),
            normalize_policy_key(Path::new("/Users/Alice/strasse"))
        );
        // Greek final sigma folds to medial sigma.
        assert_eq!(normalize_component("ΟΔΥΣΣΕΥΣ"), normalize_component("οδυσσευς"));
        // Turkish capital I with dot above folds consistently.
        assert_eq!(normalize_component("\u{0130}"), "i\u{0307}");
    }

    #[test]
    fn normalizes_nfc_and_nfd_identically() {
        let nfc = Path::new("/Users/Alice/caf\u{00e9}/secret.db");
        let nfd = Path::new("/Users/Alice/cafe\u{0301}/secret.db");
        assert_eq!(normalize_policy_key(nfc), normalize_policy_key(nfd));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn collapses_firmlinks_and_root_symlinks() {
        assert_eq!(
            normalize_policy_key(Path::new("/System/Volumes/Data/Users/Alice/.ssh")),
            "/users/alice/.ssh"
        );
        assert_eq!(
            normalize_policy_key(Path::new("/System/Volumes/Data/Library/Keychains")),
            "/library/keychains"
        );
        assert_eq!(
            normalize_policy_key(Path::new("/var/db/SystemPolicyConfiguration")),
            "/private/var/db/systempolicyconfiguration"
        );
        assert_eq!(
            normalize_policy_key(Path::new("/tmp/foo")),
            "/private/tmp/foo"
        );
        assert_eq!(
            normalize_policy_key(Path::new("/etc/passwd")),
            "/private/etc/passwd"
        );
        // `/System/Volumes/Data` itself must stay intact (not stripped to `/`).
        assert_eq!(
            normalize_policy_key(Path::new("/System/Volumes/Data")),
            "/system/volumes/data"
        );
    }

    #[test]
    fn descendant_checks_respect_slash_boundary() {
        assert!(is_same_or_descendant("/users/a/library/mail", "/users/a/library/mail"));
        assert!(is_same_or_descendant("/users/a/library/mail/v10", "/users/a/library/mail"));
        assert!(!is_same_or_descendant("/users/a/library/mailcache", "/users/a/library/mail"));
        assert!(!is_strict_descendant("/users/a/library/mail", "/users/a/library/mail"));
        assert!(is_strict_descendant("/users/a/library/mail/v10", "/users/a/library/mail"));
    }
}
